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
                        NavigationLink(value: Route.request(request.id)) {
                            RequestSummary(request: request)
                        }
                    }
                }
            } header: {
                Text("Waiting for you")
            }
            RecentHistorySection(model: model)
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
    /// The request screen: the whole summary is reachable (Show all) instead of cut at 3 lines.
    var expandable = false

    var body: some View {
        VStack(alignment: .leading, spacing: 4) {
            HStack(alignment: .firstTextBaseline) {
                Text(verbatim: RequestText.credentialLine(request))
                    .font(.headline)
                    .lineLimit(2)
                    .truncationMode(.middle)
                Spacer(minLength: 4)
                RiskBadge(level: request.risk?.level)
            }
            (Text(verbatim: "from " + RequestText.clientName(request) + " · ") + Text(request.createdDate, style: .relative))
                .font(.subheadline)
                .foregroundStyle(.secondary)
                .lineLimit(2)
            if !request.notified {
                Text("Assessing…").font(.subheadline).italic().foregroundStyle(.secondary)
            }
            if let summary = request.summary, !summary.isEmpty {
                if expandable {
                    ExpandableText(text: summary, lines: 4)
                } else {
                    Text(verbatim: summary).font(.body).lineLimit(3)
                }
            }
        }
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
