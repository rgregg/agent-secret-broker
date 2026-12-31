import Foundation

// The quick prompt: the iOS app's expanded notification (its Notification Content Extension,
// `ios/ASBApprover/Sources/Content`: a long press or pull-down on a prompt fetches the request from the broker, shows
// as much of it as fits, and replaces the banner's buttons with the quick prompt's), and the Mac app's banner, which
// offers the same. The buttons are the broker's (`PendingRequest.quick`, decided once for every quick place): the
// main one ("Allow for 30 min", "Approve" or "Open to enter value"), Deny, and More options (the app's full view).
// Ryan's decision (2026-12-30): no Face ID, Touch ID or passcode check on an approval, anywhere; the four facts
// (credential, host, AI description, risk) are what a quick place decides on. Foundation only, so the macOS tests
// cover it too.

/// What the expanded notification shows.
public enum ExpandedState: Equatable, Sendable {
    /// Fetching the request (the banner's own buttons stay until it is known).
    case loading
    /// The request is pending: show it, with these buttons.
    case ready(PendingRequest, [ExpandedAction])
    /// The broker's list no longer has it: decided elsewhere or expired (`status` when the broker said which).
    case settled(status: String?)
    /// A decision from these buttons is on its way.
    case sending(PendingRequest, ExpandedAction)
    /// It went through: `text` says what was sent.
    case sent(String)
    /// Could not load or send: `request` is the one shown, if any; `text` is why. The banner's buttons come back
    /// (the app then tries itself and says "Not sent" if it cannot).
    case failed(PendingRequest?, String)
    /// The app holds no session the extension can use (signed out, or not opened since this update).
    case signedOut

    /// A decision from the card is being sent, or went through: a reload (the same notification delivered again)
    /// must leave it alone, never put the request's buttons back meanwhile.
    public var decisionUnderway: Bool {
        switch self {
        case .sending, .sent: return true
        default: return false
        }
    }

    /// A settled request offers nothing: every button goes.
    public var disablesButtons: Bool {
        switch self {
        case .settled, .sent, .sending: return true
        default: return false
        }
    }
}

/// One button of the quick prompt.
public struct ExpandedAction: Equatable, Sendable, Identifiable {
    public enum Kind: Equatable, Sendable {
        /// Sends this decision (from the extension, like the app's own buttons).
        case decide(Decision)
        /// Opens the app on the request (More options); `enterValue`: on its value-entry page (Open to enter
        /// value).
        case open(enterValue: Bool)
    }

    public let kind: Kind
    public let title: String

    public init(kind: Kind, title: String) {
        self.kind = kind
        self.title = title
    }

    /// The action identifier: `asb.x.<action id>` for a decision, the banner's More options / Open to enter value
    /// for opening the app (the app's handler opens the request for those).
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
    /// Not one of the quick prompt's decisions: leave it to the app's handler.
    case forward
}

public enum ExpandedPrompt {
    public static let actionPrefix = "asb.x."
    /// The banner's More options (`PromptNotifications.reviewAction`): the app opens the request.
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

    /// The quick prompt's main button for `r`: Open to enter value for a value typed on the page, else the broker's
    /// (`quick.primary`, Approve or a `risk` timed approval the request offers), else, from an older broker without
    /// `quick`, Approve when its banner may approve. Nil: no main button (Deny and More options only).
    public static func primary(_ r: PendingRequest) -> ExpandedAction? {
        if r.entryUrl != nil {
            return enterValue
        }
        guard let q = r.quick else {
            // the older broker's banner rule: no Approve on a reviewed kind, a held one or one the policy keeps off
            return r.bannerActions.contains(.approve) && r.actions.contains(.approve) && r.hold == nil
                && r.review == nil ? approve : nil
        }
        guard let p = q.primary else { return nil }
        if p.action == "enter" {
            return enterValue
        }
        guard let d = Decision(actionID: p.action), d == .approve || d.isQuickGrant, r.actions.contains(d) else {
            return nil
        }
        if case .grant(_, let m) = d, m > grantMinutesMax {
            // Past the "Allow for" buttons registered ahead (as the broker's iPhone categories): approve once.
            return r.actions.contains(.approve) ? approve : nil
        }
        return ExpandedAction(kind: .decide(d), title: title(for: d))
    }

    /// The main button's title for a decision: "Approve", or "Allow for 30 min" (`prompt.fmt_minutes`'s words; the
    /// Mac registers its categories with these titles ahead, so they are made here, not taken from the broker).
    public static func title(for d: Decision) -> String {
        if case .grant(_, let m) = d {
            return "Allow for " + (m >= 60 && m % 60 == 0 ? "\(m / 60) hr" : "\(m) min")
        }
        return approveTitle
    }

    /// Whether the request may be approved from the quick prompt (its main button is a decision).
    public static func approvable(_ r: PendingRequest) -> Bool {
        primary(r)?.decision != nil
    }

    /// Why the quick prompt has no main button, in a line the card shows; nil when it has one (or it offers nothing
    /// but Deny). A value to type, or the broker's hold.
    public static func appReason(_ r: PendingRequest) -> String? {
        if r.entryUrl != nil {
            return "A value has to be typed, which this card cannot take: open the app to enter it."
        }
        guard primary(r) == nil, let hold = r.hold else { return nil }
        return hold.isEmpty ? "The broker cannot take an approval from here yet: open the app." : hold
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

    /// The quick prompt's buttons, at most three, in order: the main one (`primary`), Deny (when the broker offers
    /// it), More options (always: it opens the app on the request, where every other choice is).
    public static func actions(for r: PendingRequest) -> [ExpandedAction] {
        var out: [ExpandedAction] = []
        if let first = primary(r) {
            out.append(first)
        }
        if r.actions.contains(.deny), r.quick.map({ $0.deny != nil }) ?? r.bannerActions.contains(.deny) {
            out.append(deny)
        }
        out.append(moreOptions)
        return out
    }

    /// Whether a banner button that carries no quick prompt (an older category's Approve, Allow for N min or Deny)
    /// may send `d` for `r` as the broker lists it now: only what the quick prompt offers (Approve also in place of
    /// its timed approval), never on a review (the banner sends no digest) or an answer to a question it did not
    /// show. An unreadable quick prompt offers nothing.
    public static func bannerOffers(_ r: PendingRequest, _ d: Decision) -> Bool {
        guard r.actions.contains(d) else { return false }
        let offered = actions(for: r).compactMap { a -> Decision? in
            if case .decide(let x) = a.kind { return x }
            return nil
        }
        if d == .deny {
            return offered.contains(.deny)
        }
        guard r.review == nil, r.hold == nil, (r.quick?.primary?.confirm ?? "").isEmpty,
              r.quick?.primary?.reviewed == nil else { return false }
        return offered.contains(d) || (d == .approve && offered.contains { $0.isQuickGrant })
    }

    public static let approveTitle = "Approve"
    public static let denyTitle = "Deny"
    public static let moreOptionsTitle = "More options"
    public static let enterValueTitle = "Open to enter value"
    static let approve = ExpandedAction(kind: .decide(.approve), title: approveTitle)
    static let deny = ExpandedAction(kind: .decide(.deny), title: denyTitle)
    static let enterValue = ExpandedAction(kind: .open(enterValue: true), title: enterValueTitle)
    /// Opens the app on the request.
    public static let moreOptions = ExpandedAction(kind: .open(enterValue: false), title: moreOptionsTitle)

    /// The most minutes a quick "Allow for" button is registered for ahead (`apns.GRANT_MINUTES_MAX`).
    public static let grantMinutesMax = 60

    /// Every list of buttons `actions(for:)` can give, for a platform that has to register them ahead (the Mac's
    /// notification categories, `categoryID(for:)`): each main button ("Allow for" 1-60 minutes, Approve, Open to
    /// enter value, none), with and without Deny.
    public static let actionSets: [[ExpandedAction]] = {
        let grants = (1...grantMinutesMax).map { m -> ExpandedAction? in
            let d = Decision.grant(kind: .risk, minutes: m)
            return ExpandedAction(kind: .decide(d), title: title(for: d))
        }
        var out: [[ExpandedAction]] = []
        for first in grants + [approve, enterValue, nil] {
            for withDeny in [true, false] {
                out.append([first, withDeny ? deny : nil, moreOptions].compactMap { $0 })
            }
        }
        return out
    }()

    /// A notification category's identifier for a list of card buttons (the Mac registers one per `actionSets`).
    public static func categoryID(for actions: [ExpandedAction]) -> String {
        "ASB_CARD:" + actions.map(\.id).joined(separator: ",")
    }

    /// The card's line for a review's question (nil without one, or when the card cannot approve): the main
    /// button's tap is the answer.
    public static func questionLine(_ r: PendingRequest) -> String? {
        guard approvable(r), let q = r.quick?.primary?.confirm ?? r.review?.question, !q.isEmpty else { return nil }
        return "\(q) Approving answers yes."
    }

    /// The card's text as one string, for a platform that shows plain text and cuts what does not fit (the Mac's
    /// banner body): a review's question first (the main button answers it), then what the request does (the AI's
    /// summary is enough on its own, "AI: " in front when a model wrote it), then what an approval is of, else the
    /// target.
    public static func compactText(_ r: PendingRequest) -> String {
        // the question first: the main button's tap answers it, and a banner that cuts the rest still shows it
        var parts: [String] = questionLine(r).map { [$0] } ?? []
        if let p = r.prompt, !p.description.isEmpty {
            parts.append((p.ai ? "AI: " : "") + p.description)
        } else if let s = r.summary, !s.isEmpty {
            parts.append((r.summarySource == "model" ? "AI: " : "") + s)
        } else {
            let names = r.credentials.isEmpty ? kindLabel(r.mode) : r.credentials.joined(separator: ", ")
            parts.append("\(names) from \(r.client.name ?? r.client.id ?? "an unknown client")")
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
    /// of what was shown: the same facts, and the review the broker named (its digest goes with it, as from the app;
    /// the tap answers the review's question, so `confirmed` is sent when it has one).
    public static func resolve(actionID: String, shown: PendingRequest?, fresh: PendingRequest?) -> ExpandedResolution {
        guard let decision = decision(fromAction: actionID) else { return .forward }
        guard let fresh else { return .settled }
        guard let shown, shown.id == fresh.id else { return .changed(fresh) }
        guard actions(for: fresh).contains(where: { $0.id == actionID }) else {
            return .changed(fresh)
        }
        if decision == .deny {
            return .send(.deny, nil)
        }
        guard sameFacts(shown, fresh) else { return .changed(fresh) }
        return .send(decision, reviewed(fresh, decision))
    }

    /// The review an approval from the quick prompt is sent with: the broker's (`quick.primary.reviewed`, with
    /// `confirmed` when it asks a question), else, from an older broker, the request's own review, never confirmed
    /// (its banner approves no reviewed kind).
    static func reviewed(_ r: PendingRequest, _ d: Decision) -> Reviewed? {
        if let p = r.quick?.primary, let digest = p.reviewed {
            return Reviewed(digest: digest, confirmed: !(p.confirm ?? "").isEmpty)
        }
        return r.reviewed(for: d, confirmed: false)
    }

    /// Nothing an approval depends on changed since the card showed it: the review, the quick prompt, the target,
    /// the credentials, the risk, the summary shown first, and the http headers and body.
    static func sameFacts(_ a: PendingRequest, _ b: PendingRequest) -> Bool {
        a.review == b.review && a.quick == b.quick && a.target == b.target && a.targetComplete == b.targetComplete
            && a.credentials == b.credentials && a.risk?.level == b.risk?.level && a.prompt?.risk == b.prompt?.risk
            && a.prompt?.description == b.prompt?.description && a.summary == b.summary
            && a.mode == b.mode && a.details == b.details && a.entryUrl == b.entryUrl && a.hold == b.hold
    }

    /// What a request is for, in a few words: its credential, else its credentials, else its kind.
    public static func subject(_ r: PendingRequest) -> String {
        r.prompt.map(\.credential).flatMap { $0.isEmpty ? nil : $0 }
            ?? (r.credentials.isEmpty ? kindLabel(r.mode) : r.credentials.joined(separator: ", "))
    }

    /// What a decision's result says in the view (and whether it went through).
    public static func outcome(_ result: DecideResult, _ action: ExpandedAction) -> (sent: Bool, text: String) {
        switch result {
        case .ok:
            switch action.decision {
            case .some(.deny): return (true, "Denied.")
            case .some(.grant(_, let m)): return (true, "Approved, and allowed for \(ApprovalChoices.long(m)).")
            default: return (true, "Approved.")
            }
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
