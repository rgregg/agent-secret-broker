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
                    .navigationDestination(for: Route.self) { route in
                        switch route {
                        case .request(let id):
                            RequestDetailView(model: model, requestID: id)
                        case .history(let id):
                            HistoryDetailView(model: model, requestID: id)
                        case .allHistory:
                            HistoryListView(model: model)
                        }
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
                        .disabled(model.isSigningIn)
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
                    if model.canCancelSignIn {
                        Button("Cancel", role: .cancel) { model.cancelSignIn() }
                    }
                } footer: {
                    Text("Anyone who can unlock this \(AppModel.deviceKind) can approve your agents' requests from it.")
                }
            }
            .readableWidth()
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
            if let yolo = model.yoloLine {
                // YOLO mode is on: say so first, with the way to turn it off (never on: that is the approval site's).
                Section {
                    Label {
                        Text(verbatim: yolo)
                    } icon: {
                        Image(systemName: "exclamationmark.triangle.fill").foregroundStyle(.orange)
                    }
                    Button("Turn YOLO mode off", role: .destructive) { model.turnYoloOff() }
                }
            }
            if !model.notificationsAllowed || !model.timeSensitiveAllowed || model.pushProblem != nil {
                Section {
                    NotificationWarnings(model: model)
                }
            }
            Section {
                switch ListPlaceholder.of(rowCount: model.requests.count, loaded: model.listVersion != nil,
                                          reachable: model.state != .unreachable) {
                case .none:
                    ForEach(model.requests) { request in
                        NavigationLink(value: Route.request(request.id)) {
                            RequestSummary(request: request)
                        }
                    }
                case .loading:
                    HStack(spacing: 10) {
                        ProgressView()
                        Text("Loading requests…").foregroundStyle(.secondary)
                    }
                    .accessibilityElement(children: .combine)
                case .unreachable:
                    Text("Couldn't load the requests yet. The app keeps trying.")
                        .foregroundStyle(.secondary)
                case .empty:
                    VStack(alignment: .leading, spacing: 8) {
                        Text("Nothing is waiting for you.")
                            .foregroundStyle(.secondary)
                        if model.webURL != nil {
                            Button("Open broker") { model.openBroker() }
                        }
                    }
                }
            } header: {
                HStack(spacing: 6) {
                    Text("Waiting for you")
                    // Back on screen the list may be old: say it is being fetched (pull to refresh has its own).
                    if model.isRefreshing && model.listVersion != nil {
                        Spacer()
                        ProgressView().controlSize(.mini)
                        Text("Refreshing…")
                    }
                }
                .accessibilityElement(children: .combine)
                .accessibilityAddTraits(.isHeader)
            }
            if !model.grants.isEmpty {
                Section {
                    ForEach(model.grants) { grant in
                        VStack(alignment: .leading, spacing: 4) {
                            Text(verbatim: grant.covers)
                            Text(verbatim: grant.detail)
                                .font(.caption)
                                .foregroundStyle(.secondary)
                        }
                        .swipeActions {
                            Button("Revoke", role: .destructive) { model.revokeGrant(grant.id) }
                        }
                        .contextMenu {
                            Button("Revoke", role: .destructive) { model.revokeGrant(grant.id) }
                        }
                    }
                } header: {
                    Text("Timed approvals")
                } footer: {
                    Text("Swipe a timed approval to revoke it.")
                }
            }
            RecentHistorySection(model: model)
        }
        .readableWidth()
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
        #if DEBUG
        .onAppear {
            if Demo.openSettings {
                Demo.openSettings = false
                showSettings = true
            }
        }
        #endif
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
    /// The request screen: the whole summary is reachable (Show all) instead of cut at 3 lines.
    var expandable = false

    /// Design v2's four facts: the credential, the risk, the machine asking, and what the agent is trying to do
    /// (tagged AI when a model wrote it). From the broker's `prompt` when it sends one, else the older fields.
    var body: some View {
        let facts = request.prompt
        VStack(alignment: .leading, spacing: 4) {
            HStack(alignment: .firstTextBaseline) {
                Text(verbatim: RequestText.credentialLine(request))
                    .font(.headline)
                    .lineLimit(2)
                    .truncationMode(.middle)
                Spacer(minLength: 4)
                RiskBadge(level: request.risk?.level)
            }
            (Text(verbatim: "from " + RequestText.machine(request) + " · ") + Text(request.createdDate, style: .relative))
                .font(.subheadline)
                .foregroundStyle(.secondary)
                .lineLimit(2)
            if !request.notified {
                Text("Assessing…").font(.subheadline).italic().foregroundStyle(.secondary)
            }
            if let text = RequestText.description(request, short: !expandable), !text.isEmpty {
                HStack(alignment: .firstTextBaseline, spacing: 6) {
                    if facts?.ai ?? (request.summarySource == "model") {
                        AITag()
                    }
                    if expandable {
                        ExpandableText(text: text, lines: 4)
                    } else {
                        Text(verbatim: text).font(.body).lineLimit(3)
                    }
                }
            }
        }
    }
}

/// Marks text a model wrote from the request (which the agent can influence): read it, do not trust it.
struct AITag: View {
    var body: some View {
        Text("AI")
            .font(.caption2.weight(.bold))
            .dynamicTypeSize(...DynamicTypeSize.accessibility1)
            .padding(.horizontal, 5)
            .padding(.vertical, 1)
            .foregroundStyle(Color.accentColor)
            .overlay(RoundedRectangle(cornerRadius: 4).stroke(Color.accentColor, lineWidth: 1))
            .fixedSize()
            .accessibilityLabel("Written by AI")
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
                        Text("This broker does not send approval prompts to iPhones or iPads yet (no apns transport). "
                             + "The list here still works while the app is open.")
                    } else if model.deviceID == nil {
                        Text("Not registered for approval prompts yet.")
                    }
                    ForEach(model.devices) { device in
                        VStack(alignment: .leading, spacing: 2) {
                            HStack {
                                Text(verbatim: device.name)
                                if device.id == model.deviceID {
                                    Text("This \(AppModel.deviceKind)").font(.caption).foregroundStyle(.secondary)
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
                    NotificationWarnings(model: model)
                }
                Section {
                    Button("Sign out", role: .destructive) {
                        model.signOut()
                        dismiss()
                    }
                } footer: {
                    Text("Signing out also stops approval prompts to this \(AppModel.deviceKind).")
                }
            }
            .readableWidth()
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

/// On a wide screen (an iPad, full screen or in a large window) a list or form keeps a readable width: its content
/// gets side margins so it is at most `maxWidth` wide, centred, while the scroll view itself (its indicator, pull to
/// refresh, the background) stays full width. The iPhone keeps the system's margins: the modifier does nothing there.
struct ReadableWidth: ViewModifier {
    static let maxWidth: CGFloat = 700
    /// The system's side margin for an inset grouped list at regular width: below `maxWidth` plus two of these, the
    /// system's margins are kept.
    static let minMargin: CGFloat = 20

    @State private var width: CGFloat = 0

    /// The side margin for a list `width` wide, or nil (the system's own margin: compact width, Slide Over, a form
    /// sheet) when the content fits within `maxWidth` anyway.
    static func margin(width: CGFloat) -> CGFloat? {
        guard width > maxWidth + 2 * minMargin else { return nil }
        return ((width - maxWidth) / 2).rounded(.down)
    }

    @ViewBuilder
    func body(content: Content) -> some View {
        if UIDevice.current.userInterfaceIdiom == .pad {
            content
                .contentMargins(.horizontal, Self.margin(width: width), for: .scrollContent)
                .onGeometryChange(for: CGFloat.self) { $0.size.width } action: { width = $0 }
        } else {
            content
        }
    }
}

extension View {
    func readableWidth() -> some View { modifier(ReadableWidth()) }
}

struct RiskBadge: View {
    let level: String?

    var body: some View {
        if let level, !level.isEmpty {
            Text(verbatim: level.uppercased())
                .font(.caption2.weight(.semibold))
                .lineLimit(1)
                .fixedSize()
                .dynamicTypeSize(...DynamicTypeSize.accessibility1)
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

enum RequestText {
    static func credentialLine(_ r: PendingRequest) -> String {
        r.credentials.isEmpty ? r.mode : r.credentials.joined(separator: ", ")
    }

    static func clientName(_ r: PendingRequest) -> String {
        r.client.name ?? r.client.id ?? "an unknown client"
    }

    /// The machine asking (the broker's words: the client, and the machine list's name for its address), else the
    /// client.
    static func machine(_ r: PendingRequest) -> String {
        if let m = r.prompt?.machine, !m.isEmpty {
            return m
        }
        return clientName(r)
    }

    /// What the agent is trying to do: the broker's description (its short form for a list row), else the summary.
    static func description(_ r: PendingRequest, short: Bool) -> String? {
        if let p = r.prompt {
            let text = short && !p.short.isEmpty ? p.short : p.description
            if !text.isEmpty {
                return text
            }
        }
        return r.summary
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
