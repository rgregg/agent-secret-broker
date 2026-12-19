import SwiftUI
import ASBApproverKit

/// One pending request. Collapsed: design v2's four facts (credential, risk badge, the machine asking, and what the
/// agent is trying to do, tagged AI when a model wrote it). Expanded (the advanced view): also the target, the risk
/// reasons and the masked details. The main action is "Allow N min" where the broker offers a default grant.
///
/// Every string that comes from the request is attacker-influenced and is shown with
/// `Text(verbatim:)` only: never Markdown, attributed or HTML text.
struct RequestRow: View {
    let request: PendingRequest
    let model: AppModel

    /// The "Always" variant waiting for confirmation, if any.
    @State private var pendingAlways: Decision?
    /// The review's confirmation question, while it is being asked, and the digest of the review shown when it
    /// was asked: that review is the one approved (a review that changed meanwhile is refused by the broker).
    @State private var pendingConfirm: PendingConfirm?

    struct PendingConfirm: Equatable {
        let question: String
        let digest: String
    }

    /// A grant whose kind asks first (option 4, anything with this credential; a root command's every root command
    /// from this machine), while it is being asked. On a request whose review asks its own question the dialog asks
    /// both, and `digest` pins the review shown then.
    @State private var pendingGrant: PendingGrant?

    struct PendingGrant: Equatable {
        let decision: Decision
        let duration: String
        let question: String
        var digest: String? = nil
    }

    private var expanded: Bool { model.expandedIDs.contains(request.id) }
    private var busy: Bool { model.busyIDs.contains(request.id) }

    var body: some View {
        VStack(alignment: .leading, spacing: 8) {
            Button {
                model.toggleExpanded(request.id)
            } label: {
                summaryBlock
                    .contentShape(Rectangle())
            }
            .buttonStyle(.plain)

            if expanded {
                expandedBlock
            }

            actionBar
        }
        .padding(.horizontal, 12)
        .padding(.vertical, 10)
        .background(model.focusedRequestID == request.id ? Color.accentColor.opacity(0.08) : Color.clear)
        .confirmationDialog(Text("Always approve?"),
                            isPresented: Binding(get: { pendingAlways != nil },
                                                 set: { if !$0 { pendingAlways = nil } }),
                            titleVisibility: .visible,
                            presenting: pendingAlways) { decision in
            Button("Always approve") {
                model.decide(request, decision)
                pendingAlways = nil
            }
            Button("Cancel", role: .cancel) {
                pendingAlways = nil
            }
        } message: { decision in
            Text(verbatim: Self.alwaysMessage(request, decision))
        }
        .confirmationDialog(Text(verbatim: request.approveLabel + "?"),
                            isPresented: Binding(get: { pendingConfirm != nil },
                                                 set: { if !$0 { pendingConfirm = nil } }),
                            titleVisibility: .visible,
                            presenting: pendingConfirm) { asked in
            Button(role: .destructive) {
                model.approveConfirmed(request, digest: asked.digest)
                pendingConfirm = nil
            } label: {
                Text(verbatim: request.approveLabel)
            }
            Button("Cancel", role: .cancel) {
                pendingConfirm = nil
            }
        } message: { asked in
            Text(verbatim: asked.question)
        }
        .confirmationDialog(Text("Keep approving?"),
                            isPresented: Binding(get: { pendingGrant != nil },
                                                 set: { if !$0 { pendingGrant = nil } }),
                            titleVisibility: .visible,
                            presenting: pendingGrant) { asked in
            Button(role: .destructive) {
                if let digest = asked.digest {
                    model.decideConfirmed(request, asked.decision, digest: digest)
                } else {
                    model.decide(request, asked.decision)
                }
                pendingGrant = nil
            } label: {
                Text(verbatim: "Approve for \(asked.duration)")
            }
            Button("Cancel", role: .cancel) {
                pendingGrant = nil
            }
        } message: { asked in
            Text(verbatim: asked.question)
        }
    }

    // MARK: - Pieces

    private var summaryBlock: some View {
        HStack(alignment: .top, spacing: 8) {
            Image(systemName: expanded ? "chevron.down" : "chevron.right")
                .font(.caption)
                .foregroundStyle(.secondary)
                .frame(width: 10)
                .padding(.top, 3)
            VStack(alignment: .leading, spacing: 3) {
                HStack(alignment: .firstTextBaseline) {
                    Text(verbatim: Self.credentialLine(request))
                        .font(.headline)
                        .lineLimit(expanded ? nil : 1)
                    Spacer(minLength: 4)
                    RiskBadge(level: request.risk?.level)
                }
                HStack(spacing: 4) {
                    Text(verbatim: "from " + Self.machine(request))
                    Text(verbatim: "·")
                    Text(request.createdDate, style: .relative)
                }
                .font(.caption)
                .foregroundStyle(.secondary)
                .lineLimit(1)
                if let hold = request.hold, !hold.isEmpty {
                    Text(verbatim: hold)
                        .font(.caption)
                        .foregroundStyle(.orange)
                        .fixedSize(horizontal: false, vertical: true)
                }
                if !request.notified {
                    Text("Assessing…")
                        .font(.caption)
                        .italic()
                        .foregroundStyle(.secondary)
                }
                if let text = Self.description(request, short: !expanded), !text.isEmpty {
                    HStack(alignment: .firstTextBaseline, spacing: 5) {
                        if request.prompt?.ai ?? (request.summarySource == "model") {
                            Text("AI")
                                .font(.caption2.weight(.bold))
                                .padding(.horizontal, 4)
                                .foregroundStyle(Color.accentColor)
                                .overlay(RoundedRectangle(cornerRadius: 3).stroke(Color.accentColor, lineWidth: 1))
                                .fixedSize()
                                .help("Written by a model from the request; not verified.")
                                .accessibilityLabel("Written by AI")
                        }
                        Text(verbatim: text)
                            .font(.callout)
                            .lineLimit(expanded ? nil : 2)
                            .fixedSize(horizontal: false, vertical: true)
                    }
                }
            }
        }
    }

    private var expandedBlock: some View {
        VStack(alignment: .leading, spacing: 6) {
            if let target = request.target, !target.isEmpty {
                Text(verbatim: target)
                    .font(.system(.caption, design: .monospaced))
                    .textSelection(.enabled)
                    .fixedSize(horizontal: false, vertical: true)
            }
            if let reasons = request.risk?.reasons, !reasons.isEmpty {
                Text(verbatim: "Why: " + reasons.joined(separator: "; "))
                    .font(.caption)
                    .foregroundStyle(.secondary)
                    .fixedSize(horizontal: false, vertical: true)
            }
            if let details = request.details, details != .null {
                Text(verbatim: DetailsText.render(details))
                    .font(.system(.caption2, design: .monospaced))
                    .textSelection(.enabled)
                    .fixedSize(horizontal: false, vertical: true)
                    .padding(6)
                    .frame(maxWidth: .infinity, alignment: .leading)
                    .background(Color.secondary.opacity(0.08))
                    .clipShape(RoundedRectangle(cornerRadius: 4))
            }
            if let review = request.review {
                // The exact text the approval page shows; Approve is offered only while it is on screen.
                ScrollView {
                    Text(verbatim: review.text)
                        .font(.system(.caption, design: .monospaced))
                        .textSelection(.enabled)
                        .fixedSize(horizontal: false, vertical: true)
                        .frame(maxWidth: .infinity, alignment: .leading)
                        .padding(6)
                }
                .frame(maxHeight: 320)
                .scrollIndicators(.visible)     // a long review shows it scrolls (nothing below the fold hides)
                .background(Color.secondary.opacity(0.08))
                .clipShape(RoundedRectangle(cornerRadius: 4))
            }
            Text(verbatim: "Mode: \(request.mode)")
                .font(.caption2)
                .foregroundStyle(.secondary)
        }
        .padding(.leading, 18)
    }

    /// Buttons for exactly the request's `actions`, plus "Open in browser".
    private var actionBar: some View {
        let actions = request.actions
        // A request with a review offers nothing that approves until the review is on screen.
        let reviewHidden = request.review != nil && !expanded
        let grants: [GrantOption] = reviewHidden ? [] : request.grantOptions
        // No review to read first: a request with a review is approved only from its own button.
        let allow: Decision? = reviewHidden || request.review != nil ? nil : request.defaultGrant
        return HStack(spacing: 6) {
            if actions.contains(.deny) {
                Button("Deny", role: .destructive) {
                    model.decide(request, .deny)
                }
            }
            if request.entryUrl != nil {
                // A value is typed on the approval page: the app can only open it there.
                Button("Open to enter value") {
                    model.openEntry(request)
                }
                .buttonStyle(.borderedProminent)
            }
            if actions.contains(.approve) {
                if request.review != nil && !expanded {
                    // Read first: this opens the review, which holds the Approve button.
                    Button("Review…") {
                        model.toggleExpanded(request.id)
                    }
                } else if let review = request.review, let question = review.confirm {
                    Button {
                        pendingConfirm = PendingConfirm(question: question, digest: review.digest)
                    } label: {
                        Text(verbatim: request.approveLabel)
                    }
                } else {
                    Button {
                        model.decide(request, .approve)
                    } label: {
                        Text(verbatim: allow == nil ? request.approveLabel : "Once")
                    }
                    .help(Text(verbatim: allow == nil ? "" : "Approve this request only"))
                }
            }
            if let allow, case .grant(_, let minutes) = allow {
                // design v2's main action: the approver's usual duration, option 3 (else 2), never option 4
                Button {
                    model.decide(request, allow)
                } label: {
                    Text(verbatim: "Allow " + ApprovalChoices.Duration.minutes(minutes).label)
                }
                .buttonStyle(.borderedProminent)
                .help(Text(verbatim: grants.first(where: { $0.kind == Self.kind(allow) })?.label ?? ""))
            }
            if !grants.isEmpty {
                // "Keep approving for…": one section per option (the broker's words), its minutes as items;
                // option 4 (anything with this credential) asks its question first.
                Menu("For…") {
                    ForEach(grants) { option in
                        Section {
                            ForEach(option.minutes, id: \.self) { minutes in
                                Button(Self.durationLabel(minutes)) {
                                    let decision = Decision.grant(kind: option.kind, minutes: minutes)
                                    if let question = option.confirm {
                                        let review = request.review.flatMap { r in
                                            r.confirm.map { (question: $0, digest: r.digest) }
                                        }
                                        pendingGrant = PendingGrant(decision: decision,
                                                                    duration: Self.durationLabel(minutes),
                                                                    question: review.map { $0.question + "\n\n" }
                                                                        .map { $0 + question } ?? question,
                                                                    digest: review?.digest)
                                    } else {
                                        model.decide(request, decision)
                                    }
                                }
                            }
                        } header: {
                            Text(verbatim: option.label)
                        }
                    }
                }
                .fixedSize()
            }
            if actions.contains(.always) && !reviewHidden {
                Button("Always…") {
                    pendingAlways = .always
                }
            }
            if actions.contains(.alwaysScript) && !reviewHidden {
                Button("Always (script)…") {
                    pendingAlways = .alwaysScript
                }
            }
            Spacer(minLength: 0)
            if request.browserUrl != nil {
                Button("Open in browser") {
                    model.openInBrowser(request)
                }
                .buttonStyle(.link)
            }
        }
        .controlSize(.small)
        .disabled(busy)
        .padding(.leading, 18)
    }

    // MARK: - Text

    static func credentialLine(_ r: PendingRequest) -> String {
        r.credentials.isEmpty ? r.mode : r.credentials.joined(separator: ", ")
    }

    static func clientName(_ r: PendingRequest) -> String {
        r.client.name ?? r.client.id ?? "an unknown client"
    }

    /// The machine asking (the broker's words), else the client.
    static func machine(_ r: PendingRequest) -> String {
        if let m = r.prompt?.machine, !m.isEmpty {
            return m
        }
        return clientName(r)
    }

    /// What the agent is trying to do: the broker's description (short form collapsed), else the summary.
    static func description(_ r: PendingRequest, short: Bool) -> String? {
        if let p = r.prompt {
            let text = short && !p.short.isEmpty ? p.short : p.description
            if !text.isEmpty {
                return text
            }
        }
        return r.summary
    }

    static func kind(_ d: Decision) -> GrantKind? {
        if case .grant(let k, _) = d {
            return k
        }
        return nil
    }

    static func durationLabel(_ minutes: Int) -> String {
        if minutes % 1440 == 0 {
            let days = minutes / 1440
            return days == 1 ? "1 day" : "\(days) days"
        }
        if minutes % 60 == 0 {
            let hours = minutes / 60
            return hours == 1 ? "1 hour" : "\(hours) hours"
        }
        return minutes == 1 ? "1 minute" : "\(minutes) minutes"
    }

    /// The extra line an Always confirmation carries when the request is rated high: the broker lets the human
    /// choose Always at any risk level, and the rule then covers later requests rated up to that level.
    static let highRiskAlwaysWarning = "This request is rated high risk: later matching requests will be approved "
        + "without asking even when they are rated high too."

    static func alwaysMessage(_ r: PendingRequest, _ d: Decision) -> String {
        let what = credentialLine(r)
        let who = clientName(r)
        // A session is high by code and its rule is bounded by the card instead, so it carries no warning.
        let level = r.risk?.level ?? ""
        let warn = r.mode != "session" && (level == "high" || level == "critical") ? " " + highRiskAlwaysWarning : ""
        if d == .alwaysScript {
            return "Approve \(what) for \(who) now, and every later request from this script, without asking?" + warn
        }
        if r.mode == "session" {
            // The broker stores a session rule bounded by this request and says exactly what it covers (a WebSocket
            // path also covers the paths below it). A session asking for more asks again.
            let scope = r.alwaysScope ?? "sessions on the same hosts and methods"
            return "Approve this session (\(what)) for \(who) now, and open later \(scope), up to these limits, "
                + "without asking?"
        }
        return "Approve \(what) for \(who) now, and every later matching request, without asking?" + warn
    }
}

/// The risk level as a small colored badge.
struct RiskBadge: View {
    let level: String?

    var body: some View {
        if let level, !level.isEmpty {
            Text(verbatim: level.uppercased())
                .font(.caption2.weight(.semibold))
                .padding(.horizontal, 6)
                .padding(.vertical, 2)
                .foregroundStyle(.white)
                .background(Capsule().fill(color(level)))
        }
    }

    private func color(_ level: String) -> Color {
        switch level.lowercased() {
        case "low": return .green
        case "medium": return .orange
        case "high", "critical": return .red
        default: return .gray
        }
    }
}

/// The masked `details` object as indented plain text.
enum DetailsText {
    static let maxLength = 4000

    static func render(_ value: JSONValue) -> String {
        var out = ""
        write(value, indent: 0, into: &out)
        if out.count > maxLength {
            out = String(out.prefix(maxLength)) + "\n…"
        }
        return out
    }

    private static func write(_ value: JSONValue, indent: Int, into out: inout String) {
        let pad = String(repeating: "  ", count: indent)
        switch value {
        case .object(let o):
            for key in o.keys.sorted() {
                guard let v = o[key] else { continue }
                if isScalar(v) {
                    out += pad + key + ": " + scalar(v) + "\n"
                } else {
                    out += pad + key + ":\n"
                    write(v, indent: indent + 1, into: &out)
                }
            }
        case .array(let a):
            for v in a {
                if isScalar(v) {
                    out += pad + "- " + scalar(v) + "\n"
                } else if case .array(let inner) = v, inner.allSatisfy(isScalar) {
                    out += pad + "- " + inner.map(scalar).joined(separator: ": ") + "\n"   // header pairs
                } else {
                    out += pad + "-\n"
                    write(v, indent: indent + 1, into: &out)
                }
            }
        default:
            out += pad + scalar(value) + "\n"
        }
    }

    private static func isScalar(_ v: JSONValue) -> Bool {
        switch v {
        case .object, .array: return false
        default: return true
        }
    }

    private static func scalar(_ v: JSONValue) -> String {
        switch v {
        case .null: return "null"
        case .bool(let b): return b ? "true" : "false"
        case .number(let n):
            if n.rounded() == n, abs(n) < 1e15 {
                return String(Int64(n))
            }
            return String(n)
        case .string(let s): return s
        case .object, .array: return ""
        }
    }
}
