import SwiftUI
import ASBApproverKit

// Every string that comes from a request is attacker-influenced and is shown with `Text(verbatim:)` only: never
// Markdown, attributed or HTML text.

/// One pending request: the four facts (design v2), the approval card's setting chips (opening on "Allow for N
/// min" where the broker offers it), a review to read, everything else under a collapsed Advanced, and the decision bar pinned to the bottom of the screen (the one approve button the chips set, and Deny), so
/// deciding never needs a scroll.
struct RequestDetailView: View {
    let model: AppModel
    let requestID: String

    @State private var duration: ApprovalChoices.Duration = .once
    @State private var coverID: String?
    @State private var asking: Asking?
    @State private var advanced = false
    @State private var picked = false

    /// A question asked before sending (a review's confirm, Always, or a grant of anything with the credential).
    struct Asking: Identifiable {
        let id = UUID()
        let title: String
        let message: String
        let button: String
        let decision: Decision
        let digest: String?
    }

    private var request: PendingRequest? { model.requests.first { $0.id == requestID } }

    var body: some View {
        Group {
            if let request {
                content(request)
            } else {
                ContentUnavailableView("Decided or expired", systemImage: "checkmark.circle",
                                       description: Text("This request is no longer waiting. It is in the history."))
            }
        }
        .navigationTitle("Request")
        .navigationBarTitleDisplayMode(.inline)
        .alert(asking?.title ?? "", isPresented: Binding(get: { asking != nil }, set: { if !$0 { asking = nil } }),
               presenting: asking) { ask in
            Button(ask.button, role: .destructive) {
                if let request {
                    model.decide(request, ask.decision, confirmedDigest: ask.digest)
                }
                asking = nil
            }
            Button("Cancel", role: .cancel) { asking = nil }
        } message: { ask in
            Text(verbatim: ask.message)
        }
    }

    @ViewBuilder
    private func content(_ request: PendingRequest) -> some View {
        let choices = ApprovalChoices(request: request)
        Form {
            Section {
                RequestSummary(request: request, expandable: true)
                if request.prompt?.ai ?? (request.summarySource == "model") {
                    Text("AI: written by a model from the request; not verified.")
                        .font(.footnote).foregroundStyle(.secondary)
                }
                if let hold = request.hold, !hold.isEmpty {
                    Text(verbatim: hold).foregroundStyle(.orange)
                }
            }
            if !choices.durations.isEmpty {
                approveSettings(choices)
            }
            if let review = request.review {
                Section("Review") {
                    CodeText(text: review.text, title: "Review", lines: 12)
                }
            }
            Section {
                Button {
                    withAnimation { advanced.toggle() }
                } label: {
                    HStack {
                        Text("Advanced")
                        Spacer()
                        Image(systemName: "chevron.right")
                            .rotationEffect(.degrees(advanced ? 90 : 0))
                            .foregroundStyle(.secondary)
                    }
                }
                .accessibilityValue(Text(verbatim: advanced ? "shown" : "hidden"))
            } footer: {
                if !advanced {
                    Text("The request itself, why it got this rating, and its details.")
                }
            }
            if advanced {
                advancedSections(request)
            }
        }
        .readableWidth()
        .safeAreaInset(edge: .bottom, spacing: 0) {
            DecisionBar(request: request, busy: model.busyIDs.contains(request.id), error: model.decideError,
                        approveTitle: choices.durations.isEmpty ? nil : choices.buttonTitle(duration, cover: selectedCover(choices)),
                        approveEnabled: choices.decision(duration, cover: selectedCover(choices)) != nil,
                        approve: {
                            let c = selectedCover(choices)
                            if let decision = choices.decision(duration, cover: c) {
                                approve(request, decision, cover: c)
                            }
                        },
                        deny: { model.decide(request, .deny) },
                        enterValue: { model.openEntry(request) },
                        openSite: { model.openInBrowser(request) })
        }
        .onAppear {
            #if DEBUG
            if Demo.expandAdvanced {
                advanced = true
            }
            #endif
            // Once per screen: the broker's default ("Allow for N min"), else Once. A later refresh keeps the pick.
            if !picked || !choices.durations.contains(duration) {
                let first = choices.initialSelection
                duration = first.duration
                coverID = first.coverID
                picked = true
            }
        }
    }

    /// What is not one of the four facts: the request itself, the rating's reasons, its details, the site link.
    @ViewBuilder
    private func advancedSections(_ request: PendingRequest) -> some View {
        if let target = request.target, !target.isEmpty {
            Section("Request") {
                CodeText(text: target, title: "Request")
            }
        }
        if let reasons = request.risk?.reasons, !reasons.isEmpty {
            Section("Why this rating") {
                ForEach(Array(reasons.enumerated()), id: \.offset) { _, reason in
                    Text(verbatim: reason)
                }
            }
        }
        if let details = request.details, details != .null {
            DetailSections(details: details)
        }
        if request.browserUrl != nil {
            Section {
                Button("Open on the approval site") { model.openInBrowser(request) }
            }
        }
    }

    private func selectedCover(_ choices: ApprovalChoices) -> GrantOption? {
        let covers = choices.covers(for: duration)
        return covers.first { $0.id == coverID } ?? covers.first
    }

    /// The approval card's chips: how long, and (for a timed approval) what it covers. The button they set is in
    /// the decision bar.
    @ViewBuilder
    private func approveSettings(_ choices: ApprovalChoices) -> some View {
        let covers = choices.covers(for: duration)
        let cover = selectedCover(choices)
        Section {
            ChipRow(title: "How long", items: choices.durations.map { Chip(id: $0.id, label: $0.label) },
                    selected: duration.id) { id in
                if let d = choices.durations.first(where: { $0.id == id }) {
                    duration = d
                    coverID = nil
                }
            }
            if !covers.isEmpty {
                ChipRow(title: "Covers", items: covers.map { Chip(id: $0.id, label: $0.label) }, selected: cover?.id) { id in
                    coverID = id
                }
            }
            Text(verbatim: choices.explanation(duration, cover: cover))
                .font(.footnote)
                .foregroundStyle(.secondary)
        } header: {
            Text("Approve")
        }
    }

    private func approve(_ request: PendingRequest, _ decision: Decision, cover: GrantOption?) {
        if let review = request.review, let question = review.confirm {
            // A grant that asks its own question too (a root command's "every root command from this machine")
            // asks both at once; the review's digest is pinned now, as for Approve.
            if case .grant(_, let minutes) = decision, let grantQuestion = cover?.confirm {
                asking = Asking(title: "Keep approving?", message: question + "\n\n" + grantQuestion,
                                button: ApprovalChoices(request: request).buttonTitle(.minutes(minutes), cover: cover),
                                decision: decision, digest: review.digest)
            } else {
                asking = Asking(title: request.approveLabel + "?", message: question, button: request.approveLabel,
                                decision: decision, digest: review.digest)
            }
        } else if decision == .always || decision == .alwaysScript {
            asking = Asking(title: "Always approve?", message: Self.alwaysMessage(request, decision),
                            button: "Always approve", decision: decision, digest: nil)
        } else if case .grant(_, let minutes) = decision, let question = cover?.confirm {
            asking = Asking(title: "Keep approving?", message: question,
                            button: ApprovalChoices(request: request).buttonTitle(.minutes(minutes), cover: cover),
                            decision: decision, digest: nil)
        } else {
            model.decide(request, decision)
        }
    }

    static func alwaysMessage(_ r: PendingRequest, _ d: Decision) -> String {
        let what = RequestText.credentialLine(r)
        let who = RequestText.clientName(r)
        if d == .alwaysScript {
            return "Approve \(what) for \(who) now, and every later request from this script, without asking?"
        }
        if r.mode == "session" {
            let scope = r.alwaysScope ?? "sessions on the same hosts and methods"
            return "Approve this session (\(what)) for \(who) now, and open later \(scope), up to these limits, "
                + "without asking?"
        }
        let level = r.risk?.level ?? ""
        let warn = level == "high" || level == "critical"
            ? " This request is rated high risk: later matching requests will be approved without asking even "
                + "when they are rated high too." : ""
        return "Approve \(what) for \(who) now, and every later matching request, without asking?" + warn
    }
}

/// The bottom bar of a request: Deny and the one approve button (titled by the chips), side by side, or stacked
/// when they do not fit (large text). A request the app cannot approve gets its other way forward instead: the
/// value-entry page, or the approval site.
struct DecisionBar: View {
    let request: PendingRequest
    let busy: Bool
    /// Why the last decision did not go through: shown above the buttons, where it was tapped.
    let error: String?
    /// nil: the app cannot approve this request.
    let approveTitle: String?
    let approveEnabled: Bool
    let approve: () -> Void
    let deny: () -> Void
    let enterValue: () -> Void
    let openSite: () -> Void

    private var canDeny: Bool { request.actions.contains(.deny) }

    /// Whether the bar has any button (else it is left out, not drawn empty).
    var hasButtons: Bool {
        canDeny || approveTitle != nil || request.entryUrl != nil || request.browserUrl != nil
    }

    var body: some View {
        if hasButtons || error != nil {
            bar
        }
    }

    private var bar: some View {
        VStack(spacing: 0) {
            Divider()
            barContent
                // As wide as the form's content on a wide screen (iPad), not stretched across it.
                .frame(maxWidth: ReadableWidth.maxWidth)
                .frame(maxWidth: .infinity)
        }
        .background(.bar)
    }

    private var barContent: some View {
        VStack(spacing: 0) {
            if let error {
                Label {
                    Text(verbatim: error)
                } icon: {
                    Image(systemName: "exclamationmark.triangle.fill")
                }
                .font(.subheadline)
                .foregroundStyle(.red)
                .frame(maxWidth: .infinity, alignment: .leading)
                .padding(.horizontal)
                .padding(.top, 10)
                .accessibilityAddTraits(.isStaticText)
            }
            ViewThatFits(in: .horizontal) {
                HStack(spacing: 10) { buttons(fill: false) }
                VStack(spacing: 8) { buttons(fill: true) }
            }
            .padding(.horizontal)
            .padding(.vertical, 10)
            .disabled(busy)
            .overlay {
                if busy {
                    ProgressView()
                }
            }
        }
    }

    @ViewBuilder
    private func buttons(fill: Bool) -> some View {
        if canDeny {
            Button(role: .destructive, action: deny) {
                Text("Deny")
                    .lineLimit(1)
                    .frame(maxWidth: fill ? .infinity : nil)
                    .padding(.horizontal, fill ? 0 : 6)
            }
            .buttonStyle(.bordered)
            .controlSize(.large)
            .fixedSize(horizontal: !fill, vertical: false)
        }
        if let approveTitle {
            Button(action: approve) {
                Text(verbatim: approveTitle)
                    .lineLimit(fill ? 3 : 1)
                    .multilineTextAlignment(.center)
                    .frame(maxWidth: .infinity)
            }
            .buttonStyle(.borderedProminent)
            .controlSize(.large)
            .disabled(!approveEnabled)
        } else if request.entryUrl != nil {
            Button(action: enterValue) {
                Text("Open to enter value").lineLimit(fill ? 3 : 1).frame(maxWidth: .infinity)
            }
            .buttonStyle(.borderedProminent)
            .controlSize(.large)
        } else if request.browserUrl != nil {
            Button(action: openSite) {
                Text("Open on the approval site").lineLimit(fill ? 3 : 1).frame(maxWidth: .infinity)
            }
            .buttonStyle(.bordered)
            .controlSize(.large)
        }
    }
}

struct Chip: Identifiable {
    let id: String
    let label: String
}

/// A row of selectable chips that wraps onto more lines; a chip wider than the row wraps its own text.
struct ChipRow: View {
    let title: String
    let items: [Chip]
    let selected: String?
    let pick: (String) -> Void

    var body: some View {
        VStack(alignment: .leading, spacing: 6) {
            Text(title).font(.footnote).foregroundStyle(.secondary)
            FlowLayout(spacing: 6) {
                ForEach(items) { item in
                    Button {
                        pick(item.id)
                    } label: {
                        Text(verbatim: item.label)
                            .font(.callout)
                            .multilineTextAlignment(.leading)
                            .padding(.horizontal, 12)
                            .padding(.vertical, 6)
                            .background(RoundedRectangle(cornerRadius: 14, style: .continuous)
                                .fill(item.id == selected ? Color.accentColor : Color.secondary.opacity(0.15)))
                            .foregroundStyle(item.id == selected ? Color.white : Color.primary)
                    }
                    .buttonStyle(.plain)
                    .accessibilityAddTraits(item.id == selected ? .isSelected : [])
                }
            }
        }
    }
}

/// Lays its children out left to right, wrapping to a new line when the row is full. A child wider than the row
/// gets the row's width (its text wraps) instead of running off the screen.
struct FlowLayout: Layout {
    var spacing: CGFloat = 6

    func sizeThatFits(proposal: ProposedViewSize, subviews: Subviews, cache: inout ()) -> CGSize {
        let maxWidth = proposal.width ?? .infinity
        let rows = arrange(maxWidth: maxWidth, subviews: subviews)
        let height = rows.map(\.height).reduce(0, +) + spacing * CGFloat(max(rows.count - 1, 0))
        let width = rows.map(\.width).max() ?? 0
        return CGSize(width: proposal.width ?? width, height: height)
    }

    func placeSubviews(in bounds: CGRect, proposal: ProposedViewSize, subviews: Subviews, cache: inout ()) {
        var y = bounds.minY
        for row in arrange(maxWidth: bounds.width, subviews: subviews) {
            var x = bounds.minX
            for (index, size) in zip(row.indices, row.sizes) {
                subviews[index].place(at: CGPoint(x: x, y: y), proposal: ProposedViewSize(size))
                x += size.width + spacing
            }
            y += row.height + spacing
        }
    }

    struct Row {
        var indices: [Int] = []
        var sizes: [CGSize] = []
        var width: CGFloat = 0
        var height: CGFloat = 0
    }

    /// A child's size: its natural size, or, when that is wider than the row, its size at the row's width.
    static func fitted(_ ideal: CGSize, maxWidth: CGFloat, measure: (CGFloat) -> CGSize) -> CGSize {
        guard ideal.width > maxWidth, maxWidth.isFinite else { return ideal }
        let s = measure(maxWidth)
        return CGSize(width: min(s.width, maxWidth), height: s.height)
    }

    func arrange(maxWidth: CGFloat, subviews: Subviews) -> [Row] {
        Self.rows(maxWidth: maxWidth, spacing: spacing, sizes: subviews.map { sub in
            Self.fitted(sub.sizeThatFits(.unspecified), maxWidth: maxWidth) { w in
                sub.sizeThatFits(ProposedViewSize(width: w, height: nil))
            }
        })
    }

    /// Packs sizes into rows no wider than `maxWidth` (a single oversize item gets a row of its own).
    static func rows(maxWidth: CGFloat, spacing: CGFloat, sizes: [CGSize]) -> [Row] {
        var rows: [Row] = [Row()]
        for (i, size) in sizes.enumerated() {
            let extra = rows[rows.count - 1].indices.isEmpty ? size.width : size.width + spacing
            if rows[rows.count - 1].width + extra > maxWidth, !rows[rows.count - 1].indices.isEmpty {
                rows.append(Row())
            }
            let gap: CGFloat = rows[rows.count - 1].indices.isEmpty ? 0 : spacing
            rows[rows.count - 1].indices.append(i)
            rows[rows.count - 1].sizes.append(size)
            rows[rows.count - 1].width += size.width + gap
            rows[rows.count - 1].height = max(rows[rows.count - 1].height, size.height)
        }
        return rows.filter { !$0.indices.isEmpty }
    }
}
