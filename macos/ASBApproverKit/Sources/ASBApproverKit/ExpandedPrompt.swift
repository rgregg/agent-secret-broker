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
    /// A decision from these buttons is on its way.
    case sending(PendingRequest, ExpandedAction)
    /// It went through: `text` says what was sent.
    case sent(String)
    /// Could not load or send: `request` is the one shown, if any; `text` is why. The banner's buttons come back
    /// (the app then tries itself and says "Not sent" if it cannot).
    case failed(PendingRequest?, String)
    /// The app holds no session the extension can use (signed out, or not opened since this update).
    case signedOut

    /// A settled request offers nothing: every button goes.
    public var disablesButtons: Bool {
        switch self {
        case .settled, .sent, .sending: return true
        default: return false
        }
    }
}

/// One button of the expanded notification.
public struct ExpandedAction: Equatable, Sendable, Identifiable {
    public enum Kind: Equatable, Sendable {
        /// Sends this decision (from the extension, like the app's own buttons).
        case decide(Decision)
        /// Opens the app on the request (a review that asks a question first, a hold, too much to show here);
        /// `enterValue`: on its value-entry page (the banner's Open to enter value).
        case open(enterValue: Bool)
    }

    public let kind: Kind
    public let title: String

    public init(kind: Kind, title: String) {
        self.kind = kind
        self.title = title
    }

    /// The action identifier: `asb.x.<action id>` for a decision, the banner's Review… / Open to enter value for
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
    public static func state(requestID: String, page: PendingPage, largeText: Bool = false) -> ExpandedState {
        if let r = page.requests.first(where: { $0.id == requestID }) {
            return .ready(r, actions(for: r, largeText: largeText))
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

    /// Whether the request may be approved from the notification: the broker offers Approve, there is nothing to
    /// type, nothing holds it, its review (when it has one) asks no second question, and what an approval is of
    /// fits the view whole. A review question (a root command's "Run this as root?", a changed host key) is asked
    /// in the app, never answered by one tap here.
    ///
    /// An expanded notification cannot scroll, so anything it cannot show whole is read in the app: the text an
    /// approval is of (`approvalText`: the review, else the target with an http request's headers and body) must fit `textMaxLines` lines
    /// of `textColumns` characters, headers or a body the broker cut or cannot show as text are read in the app, and at the
    /// accessibility text sizes (`largeText`) nothing is approved from here.
    public static func approvable(_ r: PendingRequest, largeText: Bool = false) -> Bool {
        guard !largeText, r.actions.contains(.approve), r.entryUrl == nil, r.hold == nil else { return false }
        if clippedKinds.contains(r.mode) {
            return false
        }
        if let review = r.review {
            return review.confirm == nil && fits(review.text)
        }
        guard case .shown = httpDetails(r), let text = approvalText(r), !text.isEmpty else { return false }
        return fits(text)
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
    public static func approvalDisplay(_ r: PendingRequest) -> String? {
        approvalText(r).flatMap(displayLines)?.joined(separator: "\n")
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
            guard b["kind"] == .string("text"), case .string(let text)? = b["text"],
                  b["truncated"] != .bool(true) else { return .notShown }
            if !text.isEmpty {
                parts.append(text)
            }
        }
        return .shown(parts.isEmpty ? nil : parts.joined(separator: "\n\n"))
    }

    /// The most the view shows of that text: lines of the narrowest notification (an iPhone SE: 34 columns of
    /// `approvalFontSize` monospaced take about 265 of its about 300 points).
    public static let textColumns = 34
    public static let textMaxLines = 8
    /// The approval text's font size in the view: fixed (not Dynamic Type), so `textColumns` columns always fit.
    public static let approvalFontSize: Double = 13

    /// Kinds whose `target` the broker may cut with no review to show instead (`env`: 200 characters of the argv,
    /// `Broker._what`), and no flag saying it did: the length that arrives cannot tell (characters are stripped
    /// after the cut), so they are always read in the app. (Every target is also cut at 2000 characters, far
    /// beyond what fits.)
    static let clippedKinds: Set<String> = ["env"]

    /// `text` as the view shows it when it can be approved: cut into lines of at most `textColumns` characters
    /// here, so the view never wraps it again and what is counted is what is drawn (the view uses a fixed-size
    /// monospaced font whose `textColumns` columns fit the narrowest notification). A line ends at every newline
    /// (LF, CR LF, U+2028, ...). Nil unless every other character is printable ASCII, the only text whose drawn
    /// width and order are known for certain (no wide or zero-width characters, no right-to-left runs, no tabs or
    /// bidi marks): any other text is read in the app. Commands, URLs and JSON almost always are.
    public static func displayLines(_ text: String) -> [String]? {
        var out: [String] = []
        for raw in text.split(omittingEmptySubsequences: false, whereSeparator: \.isNewline) {
            var line = ""
            var used = 0
            for u in raw.unicodeScalars {
                guard (0x20...0x7E).contains(u.value) else { return nil }
                if used == textColumns {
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
    static func wrappedLines(_ text: String) -> Int {
        displayLines(text)?.count ?? Int.max
    }

    static func fits(_ text: String) -> Bool {
        wrappedLines(text) <= textMaxLines
    }

    /// The buttons, in order: Approve, Deny, the timed approvals (the default "Allow for N min", and on a remote
    /// command each "Allow this host" duration), Always where the broker offers it. A request this cannot approve
    /// gets Open in the app in place of Approve.
    public static func actions(for r: PendingRequest, largeText: Bool = false) -> [ExpandedAction] {
        var out: [ExpandedAction] = []
        if approvable(r, largeText: largeText) {
            let label = r.approveLabel
            out.append(ExpandedAction(kind: .decide(.approve), title: label == "Approve" ? "Approve once" : label))
        } else if r.actions.contains(.approve) || r.entryUrl != nil || r.hold != nil {
            let entry = r.entryUrl != nil
            out.append(ExpandedAction(kind: .open(enterValue: entry),
                                      title: entry ? "Open to enter value" : "Review in app…"))
        }
        if r.actions.contains(.deny) {
            out.append(ExpandedAction(kind: .decide(.deny), title: "Deny"))
        }
        guard approvable(r, largeText: largeText) else { return out }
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

    /// The timed approvals offered here: the broker's default grant (option 3, else 2: what the banner's
    /// "Allow N min" sends), then every host-grant duration of a remote command (15 min, 1 hr, 4 hr by default),
    /// shortest first. Never "anything with this credential" or a root grant: those are the app's.
    static func grants(for r: PendingRequest) -> [Decision] {
        var out: [Decision] = []
        // The broker sends option 3 or 2 only; anything wider is the app's (with its question), whatever arrives.
        if let g = r.defaultGrant, case .grant(let kind, _) = g, kind == nil || kind == .ceiling || kind == .exact {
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
    public static func explanations(for r: PendingRequest, largeText: Bool = false) -> [String] {
        guard approvable(r, largeText: largeText) else { return [] }
        var out: [String] = []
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
    /// of the review that was shown (its digest goes with it, as from the app).
    public static func resolve(actionID: String, shown: PendingRequest?, fresh: PendingRequest?,
                               largeText: Bool = false) -> ExpandedResolution {
        guard let decision = decision(fromAction: actionID) else { return .forward }
        guard let fresh else { return .settled }
        guard let shown, shown.id == fresh.id else { return .changed(fresh) }
        guard actions(for: fresh, largeText: largeText).contains(where: { $0.id == actionID }) else {
            return .changed(fresh)
        }
        if decision == .deny {
            return .send(.deny, nil)
        }
        guard sameFacts(shown, fresh) else { return .changed(fresh) }
        return .send(decision, fresh.reviewed(for: decision, confirmed: false))
    }

    /// Nothing an approval depends on changed since the view showed it: the review, the target, the credentials,
    /// the risk (a re-rating widens what a ceiling grant covers), what each grant and Always cover, and the http
    /// headers and body shown.
    static func sameFacts(_ a: PendingRequest, _ b: PendingRequest) -> Bool {
        a.review?.digest == b.review?.digest && a.target == b.target && a.credentials == b.credentials
            && a.risk?.level == b.risk?.level && a.prompt?.risk == b.prompt?.risk
            && a.grantLabels == b.grantLabels && a.grantConfirm == b.grantConfirm && a.alwaysScope == b.alwaysScope
            && a.defaultGrant == b.defaultGrant && a.mode == b.mode && a.details == b.details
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
