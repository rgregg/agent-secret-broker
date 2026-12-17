import SwiftUI
import UIKit
import ASBApproverKit

// Every string that comes from a request is attacker-influenced and is shown with `Text(verbatim:)` only: never
// Markdown, attributed or HTML text.

struct RootView: View {
    @Bindable var model: AppModel

    var body: some View {
        if model.state == .signedOut {
            SignInView(model: model)
        } else {
            NavigationStack(path: $model.path) {
                PendingListView(model: model)
                    .navigationDestination(for: String.self) { id in
                        RequestDetailView(model: model, requestID: id)
                    }
            }
        }
    }
}

struct SignInView: View {
    @Bindable var model: AppModel

    var body: some View {
        NavigationStack {
            Form {
                Section {
                    TextField("https://broker.example", text: $model.brokerURLText)
                        .keyboardType(.URL)
                        .textInputAutocapitalization(.never)
                        .autocorrectionDisabled()
                        .onSubmit { model.beginSignIn() }
                } header: {
                    Text("Broker address")
                } footer: {
                    Text("The approval site, or the client URL agents use. Away from home the client URL needs "
                         + "Tailscale.")
                }
                if let error = model.signInError {
                    Section {
                        Text(verbatim: error).foregroundStyle(.red)
                    }
                }
                Section {
                    Button {
                        model.beginSignIn()
                    } label: {
                        HStack {
                            Text(model.isSigningIn ? "Signing in…" : "Sign in")
                            if model.isSigningIn {
                                Spacer()
                                ProgressView()
                            }
                        }
                    }
                    .disabled(model.isSigningIn || model.brokerURLText.trimmingCharacters(in: .whitespaces).isEmpty)
                } footer: {
                    Text("Anyone who can unlock this iPhone can approve your agents' requests from it.")
                }
            }
            .navigationTitle(model.needsSignInAgain ? "Sign in again" : "ASB Approver")
        }
    }
}

struct PendingListView: View {
    @Bindable var model: AppModel
    @State private var showSettings = false

    var body: some View {
        List {
            if model.state == .unreachable {
                Section {
                    Label {
                        Text(verbatim: AppModel.unreachableAdvice)
                    } icon: {
                        Image(systemName: "wifi.exclamationmark").foregroundStyle(.orange)
                    }
                }
            }
            if let error = model.decideError {
                Section {
                    Text(verbatim: error).foregroundStyle(.red)
                }
            }
            if !model.notificationsAllowed || !model.timeSensitiveAllowed || model.pushProblem != nil {
                Section {
                    NotificationWarnings(model: model)
                }
            }
            Section {
                if model.requests.isEmpty {
                    VStack(alignment: .leading, spacing: 8) {
                        Text("Nothing is waiting for you.")
                            .foregroundStyle(.secondary)
                        if model.webURL != nil {
                            Button("Open broker") { model.openBroker() }
                        }
                    }
                } else {
                    ForEach(model.requests) { request in
                        NavigationLink(value: request.id) {
                            RequestSummary(request: request)
                        }
                    }
                }
            } header: {
                Text("Waiting for you")
            }
        }
        .navigationTitle("Approvals")
        .refreshable { await model.refresh() }
        .toolbar {
            ToolbarItem(placement: .topBarTrailing) {
                Button {
                    showSettings = true
                } label: {
                    Image(systemName: "gearshape")
                }
                .accessibilityLabel("Settings")
            }
        }
        .sheet(isPresented: $showSettings) {
            SettingsView(model: model)
        }
    }
}

struct NotificationWarnings: View {
    let model: AppModel

    var body: some View {
        VStack(alignment: .leading, spacing: 6) {
            if !model.notificationsAllowed {
                Text("Notifications are off for ASB Approver, so approval prompts can't reach you.")
            } else if !model.timeSensitiveAllowed {
                Text("Time Sensitive notifications are off: a Focus can hide approval prompts.")
            }
            if let problem = model.pushProblem {
                Text(verbatim: problem)
            }
            Button("Open Settings") {
                if let url = URL(string: UIApplication.openNotificationSettingsURLString) {
                    UIApplication.shared.open(url)
                }
            }
        }
        .font(.callout)
    }
}

struct RequestSummary: View {
    let request: PendingRequest

    var body: some View {
        VStack(alignment: .leading, spacing: 4) {
            HStack(alignment: .firstTextBaseline) {
                Text(verbatim: RequestText.credentialLine(request))
                    .font(.headline)
                    .lineLimit(1)
                Spacer(minLength: 4)
                RiskBadge(level: request.risk?.level)
            }
            HStack(spacing: 4) {
                Text(verbatim: "from " + RequestText.clientName(request))
                Text(verbatim: "·")
                Text(request.createdDate, style: .relative)
            }
            .font(.caption)
            .foregroundStyle(.secondary)
            if !request.notified {
                Text("Assessing…").font(.caption).italic().foregroundStyle(.secondary)
            }
            if let summary = request.summary, !summary.isEmpty {
                Text(verbatim: summary).font(.callout).lineLimit(2)
            }
        }
    }
}

/// One request: everything the broker sends about it, then the approval card's chips and buttons.
struct RequestDetailView: View {
    let model: AppModel
    let requestID: String

    @State private var duration: ApprovalChoices.Duration = .once
    @State private var coverID: String?
    @State private var asking: Asking?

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
                                       description: Text("This request is no longer waiting."))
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
        let busy = model.busyIDs.contains(request.id)
        Form {
            Section {
                RequestSummary(request: request)
                if request.summarySource == "model" {
                    Text("Summary written by a model; not verified.").font(.caption2).foregroundStyle(.secondary)
                }
                if let hold = request.hold, !hold.isEmpty {
                    Text(verbatim: hold).foregroundStyle(.orange)
                }
            }
            if let target = request.target, !target.isEmpty {
                Section("Request") {
                    Text(verbatim: target).font(.system(.footnote, design: .monospaced)).textSelection(.enabled)
                }
            }
            if let reasons = request.risk?.reasons, !reasons.isEmpty {
                Section("Why this rating") {
                    ForEach(Array(reasons.enumerated()), id: \.offset) { _, reason in
                        Text(verbatim: reason).font(.callout)
                    }
                }
            }
            if let details = request.details, details != .null {
                Section("Details") {
                    Text(verbatim: DetailsText.render(details))
                        .font(.system(.caption, design: .monospaced))
                        .textSelection(.enabled)
                }
            }
            if let review = request.review {
                Section("Review") {
                    Text(verbatim: review.text)
                        .font(.system(.caption, design: .monospaced))
                        .textSelection(.enabled)
                }
            }
            if !choices.durations.isEmpty {
                approveSection(request, choices)
            }
            Section {
                if request.entryUrl != nil {
                    Button("Open to enter value") { model.openEntry(request) }
                }
                if request.actions.contains(.deny) {
                    Button("Deny", role: .destructive) { model.decide(request, .deny) }
                }
                if request.browserUrl != nil {
                    Button("Open on the approval site") { model.openInBrowser(request) }
                }
            }
            .disabled(busy)
        }
    }

    @ViewBuilder
    private func approveSection(_ request: PendingRequest, _ choices: ApprovalChoices) -> some View {
        let covers = choices.covers(for: duration)
        let cover = covers.first { $0.id == coverID } ?? covers.first
        let decision = choices.decision(duration, cover: cover)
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
            Button {
                guard let decision else { return }
                approve(request, decision, cover: cover)
            } label: {
                Text(verbatim: choices.buttonTitle(duration, cover: cover))
                    .frame(maxWidth: .infinity)
            }
            .buttonStyle(.borderedProminent)
            .disabled(decision == nil || model.busyIDs.contains(request.id))
        } header: {
            Text("Approve")
        } footer: {
            if model.faceIDPolicy.requiresOwner(for: .approve, risk: request.risk?.level) {
                Text("Face ID or your passcode is asked first.")
            }
        }
        .onAppear {
            if !choices.durations.contains(duration), let first = choices.durations.first {
                duration = first
            }
        }
    }

    private func approve(_ request: PendingRequest, _ decision: Decision, cover: GrantOption?) {
        if let review = request.review, let question = review.confirm {
            asking = Asking(title: request.approveLabel + "?", message: question, button: request.approveLabel,
                            decision: decision, digest: review.digest)
        } else if decision == .always || decision == .alwaysScript {
            asking = Asking(title: "Always approve?", message: Self.alwaysMessage(request, decision),
                            button: "Always approve", decision: decision, digest: nil)
        } else if case .grant(_, let minutes) = decision, let question = cover?.confirm {
            asking = Asking(title: "Keep approving?", message: question,
                            button: "Approve for \(ApprovalChoices.long(minutes))", decision: decision, digest: nil)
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

struct Chip: Identifiable {
    let id: String
    let label: String
}

/// A row of selectable chips that wraps onto more lines.
struct ChipRow: View {
    let title: String
    let items: [Chip]
    let selected: String?
    let pick: (String) -> Void

    var body: some View {
        VStack(alignment: .leading, spacing: 6) {
            Text(title).font(.caption).foregroundStyle(.secondary)
            FlowLayout(spacing: 6) {
                ForEach(items) { item in
                    Button {
                        pick(item.id)
                    } label: {
                        Text(verbatim: item.label)
                            .font(.callout)
                            .padding(.horizontal, 10)
                            .padding(.vertical, 5)
                            .background(Capsule().fill(item.id == selected ? Color.accentColor : Color.secondary.opacity(0.15)))
                            .foregroundStyle(item.id == selected ? Color.white : Color.primary)
                    }
                    .buttonStyle(.plain)
                    .accessibilityAddTraits(item.id == selected ? .isSelected : [])
                }
            }
        }
    }
}

/// Lays its children out left to right, wrapping to a new line when the row is full.
struct FlowLayout: Layout {
    var spacing: CGFloat = 6

    func sizeThatFits(proposal: ProposedViewSize, subviews: Subviews, cache: inout ()) -> CGSize {
        let rows = arrange(maxWidth: proposal.width ?? .infinity, subviews: subviews)
        let height = rows.map(\.height).reduce(0, +) + spacing * CGFloat(max(rows.count - 1, 0))
        let width = rows.map(\.width).max() ?? 0
        return CGSize(width: proposal.width ?? width, height: height)
    }

    func placeSubviews(in bounds: CGRect, proposal: ProposedViewSize, subviews: Subviews, cache: inout ()) {
        var y = bounds.minY
        for row in arrange(maxWidth: bounds.width, subviews: subviews) {
            var x = bounds.minX
            for index in row.indices {
                let size = subviews[index].sizeThatFits(.unspecified)
                subviews[index].place(at: CGPoint(x: x, y: y), proposal: ProposedViewSize(size))
                x += size.width + spacing
            }
            y += row.height + spacing
        }
    }

    private struct Row {
        var indices: [Int] = []
        var width: CGFloat = 0
        var height: CGFloat = 0
    }

    private func arrange(maxWidth: CGFloat, subviews: Subviews) -> [Row] {
        var rows: [Row] = [Row()]
        for (i, sub) in subviews.enumerated() {
            let size = sub.sizeThatFits(.unspecified)
            let extra = rows[rows.count - 1].indices.isEmpty ? size.width : size.width + spacing
            if rows[rows.count - 1].width + extra > maxWidth, !rows[rows.count - 1].indices.isEmpty {
                rows.append(Row())
            }
            let gap: CGFloat = rows[rows.count - 1].indices.isEmpty ? 0 : spacing
            rows[rows.count - 1].indices.append(i)
            rows[rows.count - 1].width += size.width + gap
            rows[rows.count - 1].height = max(rows[rows.count - 1].height, size.height)
        }
        return rows.filter { !$0.indices.isEmpty }
    }
}

struct SettingsView: View {
    let model: AppModel
    @Environment(\.dismiss) private var dismiss

    var body: some View {
        NavigationStack {
            Form {
                Section("Broker") {
                    Text(verbatim: model.brokerURLText).font(.callout).textSelection(.enabled)
                    if model.webURL != nil {
                        Button("Open broker") { model.openBroker() }
                    }
                }
                Section {
                    if !model.brokerSendsPush {
                        Text("This broker does not send approval prompts to iPhones yet (no apns transport). "
                             + "The list here still works while the app is open.")
                    } else if model.deviceID == nil {
                        Text("Not registered for approval prompts yet.")
                    }
                    ForEach(model.devices) { device in
                        VStack(alignment: .leading, spacing: 2) {
                            HStack {
                                Text(verbatim: device.name)
                                if device.id == model.deviceID {
                                    Text("This iPhone").font(.caption).foregroundStyle(.secondary)
                                }
                            }
                            Text(verbatim: Self.status(device)).font(.caption).foregroundStyle(.secondary)
                        }
                    }
                } header: {
                    Text("Approval prompts")
                } footer: {
                    Text("Prompts arrive through Apple's push service, at home or away. Viewing and deciding "
                         + "need the broker: away from home, keep Tailscale connected (turn on VPN On Demand in the "
                         + "Tailscale app).")
                }
                Section {
                    Picker("Ask for Face ID", selection: Binding(get: { model.faceIDPolicy },
                                                                 set: { model.setFaceIDPolicy($0) })) {
                        ForEach(FaceIDPolicy.allCases) { policy in
                            Text(policy.label).tag(policy)
                        }
                    }
                } header: {
                    Text("Approvals")
                } footer: {
                    Text("Deny never asks. Every Approve from a notification needs this iPhone unlocked.")
                }
                Section {
                    NotificationWarnings(model: model)
                }
                Section {
                    Button("Sign out", role: .destructive) {
                        model.signOut()
                        dismiss()
                    }
                } footer: {
                    Text("Signing out also stops approval prompts to this iPhone.")
                }
            }
            .navigationTitle("Settings")
            .navigationBarTitleDisplayMode(.inline)
            .toolbar {
                ToolbarItem(placement: .confirmationAction) {
                    Button("Done") { dismiss() }
                }
            }
            .onAppear {
                model.refreshDevices()
                model.refreshNotificationStatus()
            }
        }
    }

    static func status(_ d: RegisteredDevice) -> String {
        var parts: [String] = [d.environment == "sandbox" ? "development build" : "release build"]
        if let t = d.lastReceipt {
            parts.append("last prompt confirmed " + Self.ago(t))
        } else {
            parts.append("no prompt confirmed yet")
        }
        if let e = d.lastError, !e.isEmpty {
            parts.append("last error: " + e)
        }
        return parts.joined(separator: " · ")
    }

    static func ago(_ unix: Double) -> String {
        RelativeDateTimeFormatter().localizedString(for: Date(timeIntervalSince1970: unix), relativeTo: Date())
    }
}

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

enum RequestText {
    static func credentialLine(_ r: PendingRequest) -> String {
        r.credentials.isEmpty ? r.mode : r.credentials.joined(separator: ", ")
    }

    static func clientName(_ r: PendingRequest) -> String {
        r.client.name ?? r.client.id ?? "an unknown client"
    }
}

/// The masked `details` object as indented plain text (the Mac app's rendering).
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
                    out += pad + "- " + inner.map(scalar).joined(separator: ": ") + "\n"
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
