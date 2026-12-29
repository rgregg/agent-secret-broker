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
    /// The card's height when it is too tall for the screen with its buttons (set by the controller, `CardFit`):
    /// it shows what fits, AI summary first, and says More details has the rest. Nil: all of it fits.
    @Published var maxHeight: CGFloat?
    /// The screen has no room for the review's question with the card's buttons (`CardFit.questionFits`): Approve
    /// is withheld, since approving answers a question that would not be on screen.
    @Published var questionTooTall = false

    /// The request on screen, if one is.
    var shownRequest: PendingRequest? {
        switch state {
        case .ready(let r, _), .confirming(let r, _), .sending(let r, _): return r
        case .failed(let r, _): return r
        default: return nil
        }
    }
}

/// The expanded notification's content: the request in a compact card (what it is and how risky, what it does in
/// the AI's words, who asks, then what exactly an approval is of) under a review's question, which comes first
/// and is never cut while Approve is offered, with the buttons below it
/// always Approve, Decline and More details. The notification cannot scroll: when the card is too tall for the
/// screen with its buttons (`ExpandedModel.maxHeight`) it shows what fits in that order, cuts the rest, and says
/// More details has it. Every string from the broker is attacker-influenced plain text: shown with
/// `Text(verbatim:)` only, never Markdown. Compiled into the extension and, for its demo screen, into the app's
/// Debug build.
struct ExpandedView: View {
    @ObservedObject var model: ExpandedModel

    var body: some View {
        VStack(alignment: .leading, spacing: 12) {
            switch model.state {
            case .ready(let r, _), .confirming(let r, _), .sending(let r, _):
                if let line = ExpandedPrompt.questionLine(r), !model.questionTooTall {
                    // The review's question, which approving answers: first, and before anything else gets room,
                    // so the card's top-aligned clip never cuts it while Approve is offered (`CardFit.questionFits`
                    // measures exactly this, the padding and the "More details" line).
                    QuestionLine(text: line)
                        .layoutPriority(20)
                } else if model.questionTooTall, ExpandedPrompt.questionLine(r) != nil {
                    StatusLine(symbol: "arrow.up.forward.app", tint: .brand,
                               text: "No room here for the question approving answers: More details to decide.")
                        .layoutPriority(20)
                }
                RequestCard(request: r)
                appReason(r)
                    .layoutPriority(10)
            case .failed(let r?, _):
                RequestCard(request: r)
            default:
                headerOnly
            }
            if model.maxHeight != nil, model.shownRequest != nil {
                // Cut to fit: the rest is a tap away.
                StatusLine(symbol: "text.append", tint: .secondary, text: "More details shows all of it.")
                    .foregroundStyle(.secondary)
                    .layoutPriority(10)
            }
            status
                .layoutPriority(10)
        }
        .padding(.horizontal, 16)
        .padding(.vertical, 12)
        .frame(maxWidth: 680, alignment: .leading)
        .frame(maxWidth: .infinity, maxHeight: model.maxHeight, alignment: .topLeading)
        .clipped()
        // Large text is followed, up to a size that still leaves room for more than a few words.
        .dynamicTypeSize(...DynamicTypeSize.accessibility3)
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
        if let reason = ExpandedPrompt.appReason(r) {
            // Why there is no Approve under this card (it is decided in the app: More details).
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
                Text(verbatim: action.decision == .deny ? "Declining…" : "Approving…")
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

/// The request itself, most important first. Held to less height than it needs, it keeps the first line, the
/// credential and the AI's summary, and cuts who asks and then what is approved (the last
/// to give way is the most important: SwiftUI gives the higher `layoutPriority` its room first).
struct RequestCard: View {
    let request: PendingRequest
    @Environment(\.dynamicTypeSize) private var typeSize

    var body: some View {
        let r = request
        VStack(alignment: .leading, spacing: 8) {
            HStack(alignment: .center, spacing: 8) {
                ExpandedChip(text: ExpandedPrompt.kindLabel(r.mode), tint: .brand)
                if let level = r.prompt?.risk ?? r.risk?.level, !level.isEmpty {
                    ExpandedChip(text: level.uppercased() + " RISK", tint: Self.riskColor(level), filled: true)
                }
                Spacer(minLength: 8)
                Countdown(expires: r.expiresDate)
            }
            .layoutPriority(5)
            Text(verbatim: r.prompt?.credential.isEmpty == false ? r.prompt!.credential
                 : (r.credentials.isEmpty ? ExpandedPrompt.kindLabel(r.mode) : r.credentials.joined(separator: ", ")))
                .font(.title3.weight(.semibold))
                .lineLimit(2)
                .truncationMode(.middle)
                .layoutPriority(4)
            if let text = Self.description(r), !text.isEmpty {
                // What it does, in the AI's words when a model wrote it: enough on its own, so first.
                HStack(alignment: .firstTextBaseline, spacing: 6) {
                    if r.prompt?.ai ?? (r.summarySource == "model") {
                        Text("AI")
                            .font(.caption2.weight(.bold))
                            .padding(.horizontal, 4)
                            .overlay(RoundedRectangle(cornerRadius: 3).stroke(Color.brand, lineWidth: 1))
                            .foregroundStyle(Color.brand)
                            .accessibilityLabel("Written by AI, not verified")
                    }
                    Text(verbatim: text).font(.subheadline)
                }
                .layoutPriority(3)
            }
            facts(r)
                .layoutPriority(1)
            if let text = Self.codeText(r) {
                // What an approval is of: the review when there is one (it has the command and where it runs), else
                // the target with an http request's headers and body. Cut at the end when the card is full.
                CodeBox(label: ExpandedPrompt.approvable(r) ? (r.review != nil ? "What you approve" : Self.targetLabel(r))
                            : "What it would approve", text: text)
            }
        }
    }

    /// The text in the card's box: what an approval is of, else (not approvable) the review or the target as
    /// the broker sent it.
    static func codeText(_ r: PendingRequest) -> String? {
        let text = ExpandedPrompt.approvalText(r) ?? r.target
        guard let text, !text.isEmpty else { return nil }
        return text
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
                        Text(verbatim: row.1).font(.subheadline).lineLimit(2).truncationMode(.middle)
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

/// Monospaced text in a box, with a label (a command, a URL, a review). It follows the text size, and is cut at
/// the end when the card has no more room.
struct CodeBox: View {
    let label: String
    let text: String

    var body: some View {
        VStack(alignment: .leading, spacing: 4) {
            Text(verbatim: label).font(.caption.weight(.semibold)).foregroundStyle(.secondary)
            Text(verbatim: text)
                .font(.system(.footnote, design: .monospaced))
                .truncationMode(.tail)
                .frame(maxWidth: .infinity, alignment: .leading)
                .padding(8)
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

/// A review's question, which approving answers.
struct QuestionLine: View {
    let text: String

    var body: some View {
        Text(verbatim: text).font(.footnote.weight(.medium))
            .fixedSize(horizontal: false, vertical: true)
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
