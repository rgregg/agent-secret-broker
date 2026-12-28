import SwiftUI
import ASBApproverKit

/// The view's state, owned by the controller.
@MainActor
final class ExpandedModel: ObservableObject {
    struct Header: Equatable {
        var title = ""
        var subtitle = ""
        var body = ""
    }

    @Published var header = Header()
    @Published var state: ExpandedState = .loading {
        didSet {
            if case .ready = state {} else { notice = nil }
            onChange?()
        }
    }
    /// A line above the buttons (the request changed since it was shown).
    @Published var notice: String? {
        didSet { onChange?() }
    }
    var onChange: (() -> Void)?
    /// How much approval text the card shows whole (measured by the controller; the floor in the app's demo).
    @Published var layout: CardLayout = .narrowest

    /// The request on screen, if one is.
    var shownRequest: PendingRequest? {
        switch state {
        case .ready(let r, _), .confirming(let r, _), .sending(let r, _): return r
        case .failed(let r, _): return r
        default: return nil
        }
    }
}

/// The expanded notification's content: everything about the request a decision needs, in the order the approval
/// card has it (what it is and how risky, who asks, what exactly it does, how long it waits), then what the buttons
/// below will do. Every string from the broker is attacker-influenced plain text: shown with `Text(verbatim:)`
/// only, never Markdown. Compiled into the extension and, for its demo screen, into the app's Debug build.
struct ExpandedView: View {
    @ObservedObject var model: ExpandedModel

    var body: some View {
        VStack(alignment: .leading, spacing: 12) {
            switch model.state {
            case .ready(let r, _), .confirming(let r, _), .sending(let r, _):
                RequestCard(request: r, layout: model.layout, showsChoices: true)
                appReason(r)
            case .failed(let r?, _):
                RequestCard(request: r, layout: model.layout)
            default:
                headerOnly
            }
            status
        }
        .padding(.horizontal, 16)
        .padding(.vertical, 14)
        .frame(maxWidth: 680, alignment: .leading)
        .frame(maxWidth: .infinity, alignment: .leading)
    }

    /// The push's own text, while the request is not shown (loading, settled, signed out).
    @ViewBuilder private var headerOnly: some View {
        VStack(alignment: .leading, spacing: 3) {
            if !model.header.title.isEmpty {
                Text(verbatim: model.header.title).font(.headline).lineLimit(3)
            }
            if !model.header.subtitle.isEmpty {
                Text(verbatim: model.header.subtitle).font(.subheadline).foregroundStyle(.secondary).lineLimit(2)
            }
            if !model.header.body.isEmpty {
                Text(verbatim: model.header.body).font(.body).lineLimit(6)
            }
        }
    }

    @ViewBuilder private func appReason(_ r: PendingRequest) -> some View {
        if let reason = ExpandedPrompt.appReason(r, layout: model.layout) {
            // Why Approve is Open in app here (the button under the card).
            StatusLine(symbol: "arrow.up.forward.app", tint: .brand, text: reason)
        }
    }

    @ViewBuilder private var status: some View {
        switch model.state {
        case .loading:
            HStack(spacing: 8) {
                ProgressView()
                Text("Loading the request…").font(.subheadline).foregroundStyle(.secondary)
            }
        case .ready:
            if let notice = model.notice {
                StatusLine(symbol: "exclamationmark.triangle.fill", tint: .orange, text: notice)
            }
        case .confirming:
            HStack(spacing: 8) {
                ProgressView()
                Text("Confirm with Face ID or your passcode…").font(.subheadline).foregroundStyle(.secondary)
            }
        case .sending(_, let action):
            HStack(spacing: 8) {
                ProgressView()
                Text(verbatim: action.decision == .deny ? "Denying…" : "Sending \(action.title)…")
                    .font(.subheadline).foregroundStyle(.secondary)
            }
        case .sent(let text):
            StatusLine(symbol: "checkmark.circle.fill", tint: .green, text: text)
        case .settled(let status):
            StatusLine(symbol: status == "expired" ? "clock.badge.xmark" : "checkmark.seal",
                       tint: .secondary, text: ExpandedPrompt.settledText(status) + " Nothing is left to decide.")
        case .failed(_, let text):
            if !text.isEmpty {
                StatusLine(symbol: "wifi.exclamationmark", tint: .orange,
                           text: text + " The buttons below go to the app, which tries again.")
            }
        case .signedOut:
            StatusLine(symbol: "person.crop.circle.badge.exclamationmark", tint: .orange,
                       text: "Open ASB Approver to show the request here (sign in, or open it once after an update).")
        }
    }
}

/// The request itself.
struct RequestCard: View {
    let request: PendingRequest
    var layout: CardLayout = .narrowest
    /// Show what each button covers (and a review's question), right under what is approved.
    var showsChoices = false
    @Environment(\.dynamicTypeSize) private var typeSize

    private var approvable: Bool { ExpandedPrompt.approvable(request, layout: layout) }

    var body: some View {
        let r = request
        VStack(alignment: .leading, spacing: 10) {
            HStack(alignment: .center, spacing: 8) {
                ExpandedChip(text: ExpandedPrompt.kindLabel(r.mode), tint: .brand)
                if let level = r.prompt?.risk ?? r.risk?.level, !level.isEmpty {
                    ExpandedChip(text: level.uppercased() + " RISK", tint: Self.riskColor(level), filled: true)
                }
                Spacer(minLength: 8)
                Countdown(expires: r.expiresDate)
            }
            Text(verbatim: r.prompt?.credential.isEmpty == false ? r.prompt!.credential
                 : (r.credentials.isEmpty ? ExpandedPrompt.kindLabel(r.mode) : r.credentials.joined(separator: ", ")))
                .font(.title3.weight(.semibold))
                .lineLimit(3)
                .truncationMode(.middle)
            if approvable, let text = ExpandedPrompt.approvalDisplay(r, layout: layout) {
                // What an approval from here is of, whole (`ExpandedPrompt.approvable` checked it fits the measured
                // layout): the review when there is one (it has the command and where it runs), else the target with
                // an http request's headers and body. Already cut into the lines that were counted, in a fixed-size
                // font they fit at, so nothing wraps again; right under the title, so it is on screen first.
                CodeBox(label: r.review != nil ? "What you approve" : Self.targetLabel(r), text: text, lines: nil,
                        fontSize: ExpandedPrompt.approvalFontSize)
            }
            if showsChoices {
                // The review's question and what each timed or Always button covers: right under what is approved,
                // so they are on screen with it (the controller checks the whole card fits before offering them).
                let lines = ExpandedPrompt.explanations(for: r, layout: layout)
                if !lines.isEmpty {
                    VStack(alignment: .leading, spacing: 4) {
                        ForEach(lines, id: \.self) { line in
                            Text(verbatim: line).font(.footnote).foregroundStyle(.secondary)
                                .fixedSize(horizontal: false, vertical: true)
                        }
                    }
                }
            }
            facts(r)
            if let text = Self.description(r), !text.isEmpty {
                HStack(alignment: .firstTextBaseline, spacing: 6) {
                    if r.prompt?.ai ?? (r.summarySource == "model") {
                        Text("AI")
                            .font(.caption2.weight(.bold))
                            .padding(.horizontal, 4)
                            .overlay(RoundedRectangle(cornerRadius: 3).stroke(Color.brand, lineWidth: 1))
                            .foregroundStyle(Color.brand)
                            .accessibilityLabel("Written by AI, not verified")
                    }
                    Text(verbatim: text).font(.subheadline).lineLimit(approvable ? 3 : 5)
                }
            }
            if !approvable, let review = r.review?.text, !review.isEmpty {
                // Not approvable here: the start of what an approval is of (a script's own lines, not just "a
                // script"), to read whole in the app.
                CodeBox(label: "What you would approve (start)", text: review, lines: 10, truncation: .tail)
            } else if !approvable, let target = r.target, !target.isEmpty {
                CodeBox(label: Self.targetLabel(r), text: target, lines: 6)
            }
        }
    }

    @ViewBuilder private func facts(_ r: PendingRequest) -> some View {
        let rows: [(String, String)] = [
            ("Client", r.client.name ?? r.client.id ?? "unknown"),
            ("Machine", r.prompt?.machine ?? ""),
            ("Host", ExpandedPrompt.host(r) ?? ""),
        ].filter { !$0.1.isEmpty && !($0.0 == "Machine" && $0.1 == (r.client.name ?? "")) }
        if typeSize.isAccessibilitySize {
            VStack(alignment: .leading, spacing: 4) {
                ForEach(rows, id: \.0) { row in
                    VStack(alignment: .leading, spacing: 0) {
                        Text(verbatim: row.0).font(.caption).foregroundStyle(.secondary)
                        Text(verbatim: row.1).font(.subheadline).lineLimit(3)
                    }
                }
            }
        } else {
            Grid(alignment: .leadingFirstTextBaseline, horizontalSpacing: 10, verticalSpacing: 3) {
                ForEach(rows, id: \.0) { row in
                    GridRow {
                        Text(verbatim: row.0).font(.subheadline).foregroundStyle(.secondary)
                        Text(verbatim: row.1).font(.subheadline).lineLimit(2).truncationMode(.middle)
                    }
                }
            }
        }
    }

    static func targetLabel(_ r: PendingRequest) -> String {
        switch r.mode {
        case "http": return "Method and URL"
        case "exec", "sudo": return "Command"
        default: return "Request"
        }
    }

    static func description(_ r: PendingRequest) -> String? {
        if let p = r.prompt, !p.description.isEmpty {
            return p.description
        }
        return r.summary
    }

    static func riskColor(_ level: String) -> Color {
        switch level.lowercased() {
        case "low": return .green
        case "medium": return .orange
        case "high", "critical": return .red
        default: return .gray
        }
    }
}

/// Time left before the broker gives up on the request, counting down.
struct Countdown: View {
    let expires: Date

    var body: some View {
        TimelineView(.periodic(from: .now, by: 1)) { context in
            let left = expires.timeIntervalSince(context.date)
            HStack(spacing: 4) {
                Image(systemName: "timer")
                if left > 0 {
                    Text(verbatim: Self.format(left)).monospacedDigit()
                } else {
                    Text("time up")
                }
            }
            .font(.footnote.weight(.medium))
            .foregroundStyle(left > 0 && left < 60 ? Color.red : Color.secondary)
            .accessibilityElement(children: .ignore)
            .accessibilityLabel(left > 0 ? "Waits \(Self.format(left)) more" : "Its time is up")
        }
    }

    static func format(_ seconds: TimeInterval) -> String {
        let s = Int(seconds.rounded(.down))
        if s >= 3600 {
            return String(format: "%d:%02d:%02d", s / 3600, (s % 3600) / 60, s % 60)
        }
        return String(format: "%d:%02d", s / 60, s % 60)
    }
}

/// Monospaced text in a box, with a label (a command, a URL, a review).
struct CodeBox: View {
    let label: String
    let text: String
    /// nil: every line.
    let lines: Int?
    /// A font size that does not follow Dynamic Type (text already cut into lines that fit at it), else footnote.
    var fontSize: Double?
    var truncation: Text.TruncationMode = .middle

    var body: some View {
        VStack(alignment: .leading, spacing: 4) {
            Text(verbatim: label).font(.caption.weight(.semibold)).foregroundStyle(.secondary)
            Text(verbatim: text)
                .font(fontSize.map { Font.system(size: CGFloat($0), design: .monospaced) }
                      ?? Font.system(.footnote, design: .monospaced))
                .lineLimit(lines)
                .truncationMode(truncation)
                .fixedSize(horizontal: false, vertical: true)
                .frame(maxWidth: .infinity, alignment: .leading)
                .padding(10)
                .background(RoundedRectangle(cornerRadius: 8).fill(Color.secondary.opacity(0.12)))
        }
    }
}

struct ExpandedChip: View {
    let text: String
    let tint: Color
    var filled = false

    var body: some View {
        Text(verbatim: text)
            .font(.caption.weight(.semibold))
            .lineLimit(1)
            .fixedSize()
            .dynamicTypeSize(...DynamicTypeSize.accessibility1)
            .padding(.horizontal, 8)
            .padding(.vertical, 3)
            .foregroundStyle(filled ? Color.white : tint)
            .background(Capsule().fill(filled ? tint : tint.opacity(0.15)))
    }
}

struct StatusLine: View {
    let symbol: String
    let tint: Color
    let text: String

    var body: some View {
        HStack(alignment: .firstTextBaseline, spacing: 8) {
            Image(systemName: symbol).foregroundStyle(tint)
            Text(verbatim: text).font(.subheadline)
        }
    }
}

extension Color {
    /// The brand blue (#3B6FE0, the app's accent colour; the extension has no asset catalog).
    static let brand = Color(red: 0x3B / 255.0, green: 0x6F / 255.0, blue: 0xE0 / 255.0)
}
