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

    /// The review's confirmation question, while it is being asked, and the digest of the review shown when it
    /// was asked: that review is the one approved (a review that changed meanwhile is refused by the broker).
    @State private var pendingConfirm: PendingConfirm?

    struct PendingConfirm: Equatable {
        /// Approve's title when the dialog opened (the picks' words), its title and button.
        let title: String
        let question: String
        let digest: String
        var choices: PickedChoices? = nil
    }

    /// The page's other choices (API level 5), shown expanded: what Approve is sent with.
    @State private var picks = ChoicePicks(nil)
    @State private var picksFor: PageChoices?

    /// A lasting approval whose kind asks first (the broker's question: everything on the credential, a root
    /// command's every root command from this machine, every Always), while it is being asked. On a request whose
    /// review asks its own question the dialog asks both, and `digest` pins the review shown then.
    @State private var pendingGrant: PendingGrant?

    struct PendingGrant: Equatable {
        let decision: Decision
        let title: String
        let button: String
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
        .onAppear(perform: resetPicks)
        .onChange(of: request.choices) { resetPicks() }
        .onChange(of: request.review?.digest) {           // a dialog open on another review is dismissed
            pendingConfirm = nil
            pendingGrant = nil
        }
        .padding(.horizontal, 12)
        .padding(.vertical, 10)
        .background(model.focusedRequestID == request.id ? Color.accentColor.opacity(0.08) : Color.clear)
        .confirmationDialog(Text(verbatim: (pendingConfirm?.title ?? approveTitle) + "?"),
                            isPresented: Binding(get: { pendingConfirm != nil },
                                                 set: { if !$0 { pendingConfirm = nil } }),
                            titleVisibility: .visible,
                            presenting: pendingConfirm) { asked in
            Button(role: .destructive) {
                model.approveConfirmed(request, digest: asked.digest, choices: asked.choices)
                pendingConfirm = nil
            } label: {
                Text(verbatim: asked.title)
            }
            Button("Cancel", role: .cancel) {
                pendingConfirm = nil
            }
        } message: { asked in
            Text(verbatim: asked.question)
        }
        .confirmationDialog(Text(verbatim: pendingGrant?.title ?? "Keep approving?"),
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
                Text(verbatim: asked.button)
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
            if let offered = offeredChoices {
                MacPageChoices(choices: offered, picks: $picks)
            }
            Text(verbatim: "Mode: \(request.mode)")
                .font(.caption2)
                .foregroundStyle(.secondary)
        }
        .padding(.leading, 18)
    }

    /// The page's other choices the broker offers for Approve (API level 5), if any.
    private var offeredChoices: PageChoices? {
        guard request.actions.contains(.approve), let c = request.choices, !c.isEmpty else { return nil }
        return c
    }

    /// What Approve is sent with: the picks, expanded or not (a row collapsed after shortening a limit still
    /// sends the shorter one; picks left as they started send nothing).
    private var picked: PickedChoices? {
        offeredChoices.map { PickedChoices(picks, offered: $0) }
    }

    /// The page's other choices start at its most literal; new choices from the broker start over, and a question
    /// asked about the old ones is dismissed.
    private func resetPicks() {
        if picksFor != request.choices {
            picks = ChoicePicks(request.choices)
            picksFor = request.choices
            pendingConfirm = nil
        }
    }

    /// Approve's title for the picks ("Approve and remember", "Apply 1 of 3"), else the review's label.
    private var approveTitle: String {
        picks.approveLabel(offeredChoices, fallback: request.approveLabel)
    }

    /// The questions Approve asks first: the review's, or the broker's in its place for the picks.
    private var approveQuestions: [String] {
        picked.map { picks.questions($0.offered, review: request.review) }
            ?? [request.review?.confirm].compactMap { $0 }.filter { !$0.isEmpty }
    }

    /// The picks can be approved (always, without choices).
    private var picksValid: Bool {
        picked.map { picks.valid($0.offered) } ?? true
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
                } else if !approveQuestions.isEmpty, let review = request.review {
                    Button {
                        // the picks may ask the broker's question in place of the review's (replacing a key,
                        // applying only some entries); the review's digest is pinned now
                        pendingConfirm = PendingConfirm(title: approveTitle,
                                                        question: approveQuestions.joined(separator: "\n\n"),
                                                        digest: review.digest, choices: picked)
                    } label: {
                        Text(verbatim: approveTitle)
                    }
                    .disabled(!picksValid)
                } else {
                    Button {
                        model.decide(request, .approve, choices: picked)
                    } label: {
                        Text(verbatim: allow == nil ? approveTitle : "Once")
                    }
                    .help(Text(verbatim: allow == nil ? "" : "Approve this request only"))
                    // a question with no review to pin it to is never skipped: nothing to approve here
                    .disabled(!picksValid || !approveQuestions.isEmpty)
                }
            }
            if let allow, case .grant(_, let minutes) = allow {
                // the main action: the approver's usual duration, up to this rating, never everything
                Button {
                    model.decide(request, allow)
                } label: {
                    Text(verbatim: ExpandedPrompt.title(for: .grant(kind: .risk, minutes: minutes)))
                }
                .buttonStyle(.borderedProminent)
                .help(Text(verbatim: grants.first(where: { $0.kind == Self.kind(allow) })?.label ?? ""))
            }
            if !grants.isEmpty {
                // "Keep approving for…": one section per kind (the broker's words), its minutes as items; a kind
                // with a question (everything on the credential, a root command's) asks it first.
                Menu("For…") {
                    ForEach(grants) { option in
                        Section {
                            ForEach(option.minutes, id: \.self) { minutes in
                                Button(Self.durationLabel(minutes)) {
                                    ask(.grant(kind: option.kind, minutes: minutes), question: option.confirm,
                                        title: "Keep approving?", button: "Approve for \(Self.durationLabel(minutes))")
                                }
                            }
                        } header: {
                            Text(verbatim: option.label)
                        }
                    }
                }
                .fixedSize()
            }
            if !reviewHidden, !request.alwaysOptions.isEmpty {
                // Always, of either kind, in the broker's words; it always asks first.
                Menu("Always…") {
                    ForEach(request.alwaysOptions) { option in
                        if let kind = option.kind {
                            Button {
                                ask(.always(kind: kind),
                                    question: option.confirm ?? "Always approve \(option.label), without asking?",
                                    title: "Always approve?", button: "Always approve")
                            } label: {
                                Text(verbatim: option.label)
                            }
                        }
                    }
                }
                .fixedSize()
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

    /// Sends `decision`, or asks first: the review's own question (approving answers it) and `question`, the
    /// kind's, whichever there are. The review's digest is pinned when the dialog opens.
    private func ask(_ decision: Decision, question: String?, title: String, button: String) {
        let message = [request.review?.confirm, question].compactMap { $0 }.filter { !$0.isEmpty }
        guard !message.isEmpty else {
            model.decide(request, decision)
            return
        }
        pendingGrant = PendingGrant(decision: decision, title: title, button: button,
                                    question: message.joined(separator: "\n\n"), digest: request.review?.digest)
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
        case "high": return .red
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
