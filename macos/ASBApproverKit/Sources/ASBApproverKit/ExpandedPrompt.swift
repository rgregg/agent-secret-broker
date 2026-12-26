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
        /// Opens the app on the request (a review that asks a question first, a value to enter, a hold).
        case open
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
        case .open: return ExpandedPrompt.openAction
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
    public var foreground: Bool { kind == .open }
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

    /// Whether the request may be approved from the notification: the broker offers Approve, there is nothing to
    /// type, nothing holds it, and its review (when it has one) asks no second question and fits the view whole.
    /// A review question (a root command's "Run this as root?", a changed host key) is asked in the app, never
    /// answered by one tap here; a review too long to show in a notification is read there too.
    public static func approvable(_ r: PendingRequest) -> Bool {
        guard r.actions.contains(.approve), r.entryUrl == nil, r.hold == nil else { return false }
        // The view shows the target (method and URL, the command line) whole when it may approve.
        if clippedKinds.contains(r.mode) {
            return false
        }
        if let target = r.target, !fits(target) {
            return false
        }
        guard let review = r.review else { return true }
        return review.confirm == nil && fits(review.text)
    }

    /// The longest review the expanded notification shows (and so may approve): it shows it whole, never clipped.
    public static let reviewMaxCharacters = 1200
    public static let reviewMaxLines = 24

    /// Kinds whose `target` the broker may cut with no review to show instead (`env`: 200 characters of the argv,
    /// `Broker._what`), and no flag saying it did: the length that arrives cannot tell (characters are stripped
    /// after the cut), so they are always read in the app. (Every target is also cut at 2000 characters, beyond
    /// `reviewMaxCharacters`.)
    static let clippedKinds: Set<String> = ["env"]

    static func fits(_ text: String) -> Bool {
        text.count <= reviewMaxCharacters
            && text.split(separator: "\n", omittingEmptySubsequences: false).count <= reviewMaxLines
    }

    /// The buttons, in order: Approve, Deny, the timed approvals (the default "Allow for N min", and on a remote
    /// command each "Allow this host" duration), Always where the broker offers it. A request this cannot approve
    /// gets Open in the app in place of Approve.
    public static func actions(for r: PendingRequest) -> [ExpandedAction] {
        var out: [ExpandedAction] = []
        if approvable(r) {
            let label = r.approveLabel
            out.append(ExpandedAction(kind: .decide(.approve), title: label == "Approve" ? "Approve once" : label))
        } else if r.actions.contains(.approve) || r.entryUrl != nil || r.hold != nil {
            out.append(ExpandedAction(kind: .open, title: r.entryUrl != nil ? "Open to enter value" : "Review in app…"))
        }
        if r.actions.contains(.deny) {
            out.append(ExpandedAction(kind: .decide(.deny), title: "Deny"))
        }
        guard approvable(r) else { return out }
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
        if let g = r.defaultGrant {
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
    public static func explanations(for r: PendingRequest) -> [String] {
        guard approvable(r) else { return [] }
        var out: [String] = []
        let ds = grants(for: r)
        if let g = r.defaultGrant, case .grant(let kind, let m) = g,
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
                out.append("Always: approves this request and every later matching one, without asking.")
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
    public static func resolve(actionID: String, shown: PendingRequest?, fresh: PendingRequest?) -> ExpandedResolution {
        guard let decision = decision(fromAction: actionID) else { return .forward }
        guard let fresh else { return .settled }
        guard let shown, shown.id == fresh.id else { return .changed(fresh) }
        guard actions(for: fresh).contains(where: { $0.id == actionID }) else { return .changed(fresh) }
        if decision == .deny {
            return .send(.deny, nil)
        }
        if shown.review?.digest != fresh.review?.digest {
            return .changed(fresh)
        }
        return .send(decision, fresh.reviewed(for: decision, confirmed: false))
    }

    /// What a decision's result says in the view (and whether it went through).
    public static func outcome(_ result: DecideResult, _ action: ExpandedAction) -> (sent: Bool, text: String) {
        switch result {
        case .ok:
            return (true, action.decision == .deny ? "Denied." : "Approved (\(action.title)).")
        case .alreadyDecided, .notFound:
            return (true, "Already decided or expired.")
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
