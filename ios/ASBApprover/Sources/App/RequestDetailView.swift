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
    /// The page's other choices (API level 5): what Approve once is sent with.
    @State private var picks = ChoicePicks(nil)
    @State private var picksFor: PageChoices?

    /// A question asked before sending (a review's confirm, and the broker's question for a lasting approval: an
    /// Always, everything on the credential, a root command's).
    struct Asking: Identifiable {
        let id = UUID()
        let title: String
        let message: String
        let button: String
        let decision: Decision
        let digest: String?
        let choices: PickedChoices?
    }

    private var screen: RequestScreen { model.requestScreen(requestID) }

    private var request: PendingRequest? {
        if case .loaded(let request) = screen { return request }
        return nil
    }

    var body: some View {
        Group {
            switch screen {
            case .loaded(let request):
                content(request)
            case .loading(let slow):
                RequestLoadingView(slow: slow, preview: model.notificationPreviews[requestID])
            case .gone:
                ContentUnavailableView {
                    Label("Expired or already handled", systemImage: "checkmark.circle")
                } description: {
                    Text("The broker no longer lists this request: it was decided elsewhere, or it expired. "
                         + "It is in the history.")
                } actions: {
                    Button("Check again") { retry() }
                }
            case .failed(let message):
                ContentUnavailableView {
                    Label("Couldn't load this request", systemImage: "wifi.exclamationmark")
                } description: {
                    Text(verbatim: message)
                } actions: {
                    Button("Try again") { retry() }
                        .buttonStyle(.borderedProminent)
                }
            }
        }
        .navigationTitle("Request")
        .navigationBarTitleDisplayMode(.inline)
        .alert(asking?.title ?? "", isPresented: Binding(get: { asking != nil }, set: { if !$0 { asking = nil } }),
               presenting: asking) { ask in
            Button(ask.button, role: .destructive) {
                if let request {
                    model.decide(request, ask.decision, confirmedDigest: ask.digest, choices: ask.choices)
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
            if let offered = offeredChoices(request) {
                PageChoicesSection(choices: offered, picks: $picks, appliesNow: duration == .once)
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
                        approveTitle: choicesTitle(request)
                            ?? (choices.durations.isEmpty ? nil : choices.buttonTitle(duration, cover: selectedCover(choices))),
                        approveEnabled: choices.decision(duration, cover: selectedCover(choices)) != nil
                            && (duration != .once || offeredChoices(request).map { picks.valid($0) } ?? true),
                        approve: {
                            let c = selectedCover(choices)
                            if let decision = choices.decision(duration, cover: c) {
                                approve(request, decision, duration: duration, cover: c)
                            }
                        },
                        deny: { model.decide(request, .deny) },
                        enterValue: { model.openEntry(request) },
                        openSite: { model.openInBrowser(request) })
        }
        .onChange(of: request.choices) { resetPicks(request) }
        .onChange(of: request.review?.digest) { asking = nil }      // the dialog asked about another review
        .onAppear {
            #if DEBUG
            if Demo.expandAdvanced {
                advanced = true
            }
            #endif
            resetPicks(request)
            // Once per screen: the broker's default ("Allow for N min"), else Once. A later refresh keeps the pick.
            if !picked || !choices.durations.contains(duration) {
                let first = choices.initialSelection
                duration = first.duration
                coverID = first.coverID
                picked = true
            }
        }
    }

    /// The page's other choices start at its most literal; new choices from the broker start over, and a question
    /// asked about the old ones is dismissed.
    private func resetPicks(_ request: PendingRequest) {
        if picksFor != request.choices {
            picks = ChoicePicks(request.choices)
            picksFor = request.choices
            asking = nil
        }
    }

    /// Approve once's title for the picks ("Approve and remember", "Apply 1 of 3"), when the picks change it.
    private func choicesTitle(_ request: PendingRequest) -> String? {
        guard duration == .once, let offered = offeredChoices(request) else { return nil }
        let label = picks.approveLabel(offered, fallback: request.approveLabel)
        return label == request.approveLabel ? nil : label
    }

    /// The page's other choices the broker offers for Approve (API level 5), if any.
    private func offeredChoices(_ request: PendingRequest) -> PageChoices? {
        guard request.actions.contains(.approve), let c = request.choices, !c.isEmpty else { return nil }
        return c
    }

    private func retry() {
        Task { await model.lookUp(requestID) }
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

    /// Sends the chips' decision, or asks first: the review's question (approving answers it; its digest is pinned
    /// now) and the broker's question for the kind (both at once when there are two). An Always always asks.
    /// Approve once goes with the page's other choices (level 5), whose picks may ask the broker's question in
    /// place of the review's (replacing a pinned key, applying only some entries).
    private func approve(_ request: PendingRequest, _ decision: Decision, duration: ApprovalChoices.Duration,
                         cover: GrantOption?) {
        let choices = ApprovalChoices(request: request)
        let offered = decision == .approve ? offeredChoices(request) : nil
        let picked = offered.map { PickedChoices(picks, offered: $0) }
        let reviewQuestions = offered != nil ? picks.questions(offered, review: request.review)
            : [request.review?.confirm].compactMap { $0 }
        var kindQuestion = choices.question(duration, cover: cover)
        if duration == .always, kindQuestion == nil {
            kindQuestion = "Always approve \(cover?.label ?? "requests like this"), without asking?"
        }
        let message = (reviewQuestions + [kindQuestion].compactMap { $0 }).filter { !$0.isEmpty }
        guard !message.isEmpty else {
            model.decide(request, decision, choices: picked)
            return
        }
        let title: String
        let button: String
        switch duration {
        case .once:
            let label = offered.map { picks.approveLabel($0, fallback: request.approveLabel) } ?? request.approveLabel
            title = label + "?"
            button = label
        case .minutes:
            title = "Keep approving?"
            button = choices.buttonTitle(duration, cover: cover)
        case .always:
            title = "Always approve?"
            button = "Always approve"
        }
        // the digest shown now, whether or not the review asks a question
        asking = Asking(title: title, message: message.joined(separator: "\n\n"), button: button, decision: decision,
                        digest: request.review?.digest, choices: picked)
    }
}

/// A request screen waiting for the broker's list (opened from a notification, often before the app has it): a
/// spinner and "Loading request…", what the notification said, and after a few seconds that the broker is slow
/// to answer. Never "expired": that waits for the broker's answer.
struct RequestLoadingView: View {
    let slow: Bool
    let preview: NotificationPreview?

    var body: some View {
        Form {
            Section {
                HStack(spacing: 12) {
                    ProgressView()
                    VStack(alignment: .leading, spacing: 2) {
                        Text("Loading request…")
                            .font(.headline)
                        Text(slow ? "The broker is slow to answer. Still trying…"
                             : "Getting it from the broker.")
                            .font(.subheadline)
                            .foregroundStyle(.secondary)
                    }
                }
                .padding(.vertical, 4)
                .accessibilityElement(children: .combine)
            } footer: {
                if slow {
                    Text("Away from home, the app reaches the broker through Tailscale.")
                }
            }
            if let preview, !preview.isEmpty {
                Section {
                    VStack(alignment: .leading, spacing: 4) {
                        if !preview.title.isEmpty {
                            Text(verbatim: preview.title).font(.headline)
                        }
                        if !preview.subtitle.isEmpty {
                            Text(verbatim: preview.subtitle).font(.subheadline).foregroundStyle(.secondary)
                        }
                        if !preview.body.isEmpty {
                            Text(verbatim: preview.body)
                        }
                    }
                } header: {
                    Text("From the notification")
                } footer: {
                    Text("You can decide once the request has loaded.")
                }
            }
        }
        .readableWidth()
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
