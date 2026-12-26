import SwiftUI
import ASBApproverKit

// The approval site's History, in the app: the last few decisions under the pending list, the whole list, and one
// request in full. Every string from the broker is client-influenced and shown with `Text(verbatim:)` only.

/// The list screen's History section: the newest few finished requests and a link to the whole list.
struct RecentHistorySection: View {
    let model: AppModel

    var body: some View {
        Section {
            if let error = model.historyError {
                Text(verbatim: error).font(.subheadline).foregroundStyle(.secondary)
            } else if model.history.isEmpty {
                Text(model.historyLoaded ? "No decisions yet." : "Loading…").foregroundStyle(.secondary)
            }
            ForEach(model.history.prefix(AppModel.recentHistory)) { entry in
                NavigationLink(value: Route.history(entry.id)) {
                    HistoryRow(entry: entry)
                }
            }
            if !model.history.isEmpty {
                NavigationLink(value: Route.allHistory) {
                    Text(model.historyTotal > AppModel.recentHistory ? "All history (\(model.historyTotal))" : "All history")
                }
            }
        } header: {
            Text("History")
        }
    }
}

/// The whole history list, newest first, 25 at a time.
struct HistoryListView: View {
    let model: AppModel

    var body: some View {
        List {
            if let error = model.historyError {
                Section {
                    Text(verbatim: error).foregroundStyle(.secondary)
                }
            }
            Section {
                ForEach(model.history) { entry in
                    NavigationLink(value: Route.history(entry.id)) {
                        HistoryRow(entry: entry)
                    }
                }
                if model.historyTotal > model.history.count, !model.historyExhausted {
                    Button("Show more (\(model.historyTotal - model.history.count) older)") {
                        model.loadHistory(limit: model.history.count + APIClient.historyLimit)
                    }
                }
            } footer: {
                if model.historyTotal > 0 {
                    Text("\(model.historyTotal) finished requests. Search and filter them on the approval site.")
                }
            }
        }
        .readableWidth()
        .navigationTitle("History")
        .navigationBarTitleDisplayMode(.inline)
        .refreshable { model.loadHistory() }
        .onAppear {
            if model.historyLimit < APIClient.historyLimit {
                model.loadHistory(limit: APIClient.historyLimit)
            }
        }
    }
}

/// One finished request in a list: credentials, what it was, how it ended and when (local time).
struct HistoryRow: View {
    let entry: HistoryEntry

    var body: some View {
        VStack(alignment: .leading, spacing: 4) {
            HStack(alignment: .firstTextBaseline) {
                Text(verbatim: HistoryText.credentials(entry))
                    .font(.headline)
                    .lineLimit(2)
                    .truncationMode(.middle)
                Spacer(minLength: 6)
                OutcomeBadge(entry: entry)
            }
            if let what = entry.what, !what.isEmpty {
                Text(verbatim: what)
                    .font(.subheadline)
                    .foregroundStyle(.secondary)
                    .lineLimit(2)
                    .truncationMode(.middle)
            }
            Text(verbatim: HistoryText.rowLine(entry))
                .font(.footnote)
                .foregroundStyle(.secondary)
                .lineLimit(2)
        }
        .accessibilityElement(children: .combine)
    }
}

struct OutcomeBadge: View {
    let entry: HistoryEntry

    var body: some View {
        Text(verbatim: entry.outcome)
            .font(.caption.weight(.semibold))
            .lineLimit(1)
            .fixedSize()
            .dynamicTypeSize(...DynamicTypeSize.accessibility1)
            .padding(.horizontal, 7)
            .padding(.vertical, 2)
            .foregroundStyle(color)
            .background(Capsule().fill(color.opacity(0.15)))
    }

    private var color: Color {
        switch entry.outcomeKind {
        case .approved: return .green
        case .denied: return .red
        case .missed: return .orange
        case .other: return .secondary
        }
    }
}

/// One finished request in full: what it covered, who decided and when, the request's facts, the details the broker
/// still keeps, and its timeline.
struct HistoryDetailView: View {
    let model: AppModel
    let requestID: String

    @State private var detail: HistoryDetail?
    @State private var problem: String?

    var body: some View {
        Group {
            if let detail {
                content(detail)
            } else if let problem {
                ContentUnavailableView {
                    Label("Not available", systemImage: "clock.badge.questionmark")
                } description: {
                    Text(verbatim: problem)
                } actions: {
                    Button("Try again") { Task { await load() } }
                }
            } else {
                ProgressView()
            }
        }
        .navigationTitle("Request")
        .navigationBarTitleDisplayMode(.inline)
        .task { await load() }
    }

    private func load() async {
        problem = nil
        do {
            detail = try await model.historyDetail(id: requestID)
        } catch HistoryDetailError.notFound {
            problem = "The broker's history no longer holds this request."
        } catch HistoryDetailError.stillWaiting {
            problem = "This request is still waiting for a decision."
        } catch {
            problem = AppModel.describe(error)
        }
    }

    @ViewBuilder
    private func content(_ d: HistoryDetail) -> some View {
        let e = d.entry
        Form {
            Section {
                VStack(alignment: .leading, spacing: 6) {
                    HStack(alignment: .firstTextBaseline) {
                        Text(verbatim: HistoryText.credentials(e))
                            .font(.headline)
                        Spacer(minLength: 6)
                        OutcomeBadge(entry: e)
                    }
                    Text(verbatim: HistoryText.modeLine(e))
                        .font(.subheadline)
                        .foregroundStyle(.secondary)
                    if let summary = e.summary, !summary.isEmpty {
                        Text(verbatim: summary)
                    }
                    if let error = e.error, !error.isEmpty {
                        Text(verbatim: error).foregroundStyle(.red)
                    }
                }
            }
            Section("Decision") {
                if let scope = e.scope {
                    FieldRow(label: "Covered", value: HistoryText.capitalized(scope))
                }
                FieldRow(label: "Decided by", value: HistoryText.decidedBy(e))
                if let decided = e.decidedDate {
                    FieldRow(label: "Decided", value: HistoryText.full(decided)
                             + HistoryText.after(e.requestedDate, decided))
                }
                FieldRow(label: "Requested", value: HistoryText.full(e.requestedDate))
                if let risk = e.risk {
                    FieldRow(label: "Risk", value: risk)
                }
            }
            Section("Request") {
                if let what = e.what, !what.isEmpty, !d.fields.contains(where: \.isCode) {
                    FieldRow(label: "What", value: what, code: true)
                }
                ForEach(d.fields) { f in
                    FieldRow(label: f.label, value: f.value, code: f.isCode)
                }
                if let client = e.client, client.name != nil || client.id != nil {
                    FieldRow(label: "Client", value: HistoryText.client(client))
                }
            }
            if let details = d.details, details != .null {
                DetailSections(details: details)
            } else if let note = d.detailsNote {
                Section {
                    Text(verbatim: note).font(.footnote).foregroundStyle(.secondary)
                }
            }
            if !d.timeline.isEmpty {
                Section {
                    DisclosureGroup("Timeline (\(d.timeline.count) events)") {
                        ForEach(Array(d.timeline.enumerated()), id: \.offset) { _, ev in
                            HStack(alignment: .firstTextBaseline) {
                                Text(verbatim: ev.event.replacingOccurrences(of: "_", with: " "))
                                Spacer(minLength: 6)
                                if let date = ev.date {
                                    Text(date, format: .dateTime.hour().minute().second())
                                        .font(.subheadline.monospacedDigit())
                                        .foregroundStyle(.secondary)
                                }
                            }
                        }
                    }
                } footer: {
                    Text(verbatim: "Request id " + e.id)
                }
            }
        }
        .readableWidth()
    }
}

/// History wording, in local time.
enum HistoryText {
    static func credentials(_ e: HistoryEntry) -> String {
        e.credentials.isEmpty ? (e.modeLabel ?? e.mode) : e.credentials.joined(separator: ", ")
    }

    static func modeLine(_ e: HistoryEntry) -> String {
        var parts = [e.modeLabel ?? e.mode]
        if let name = e.client?.name, !name.isEmpty {
            parts.append("from " + name)
        }
        return parts.joined(separator: " · ")
    }

    /// The row's last line: when, and who decided (or how it ended).
    static func rowLine(_ e: HistoryEntry, now: Date = Date()) -> String {
        var parts = [short(e.decidedDate ?? e.requestedDate, now: now)]
        if e.outcome == "expired" {
            parts.append("nobody answered")
        } else if let by = e.decidedBy, !by.isEmpty {
            parts.append(by)
        }
        if let scope = e.scope, e.outcomeKind == .approved, scope != "once", !scope.hasPrefix("auto-approved") {
            parts.append(scope)
        }
        return parts.joined(separator: " · ")
    }

    static func decidedBy(_ e: HistoryEntry) -> String {
        guard let by = e.decidedBy, !by.isEmpty else {
            return e.outcome == "expired" ? "Nobody (it expired unanswered)" : "Unknown"
        }
        if let channel = e.channel, !channel.isEmpty, !by.hasPrefix("YOLO") {
            return by + ", on " + channel
        }
        return by
    }

    static func client(_ c: HistoryEntry.ClientInfo) -> String {
        switch (c.name, c.id) {
        case let (name?, id?) where name != id: return "\(name) (\(id))"
        case let (name?, _): return name
        case let (nil, id?): return id
        default: return ""
        }
    }

    static func capitalized(_ s: String) -> String {
        s.prefix(1).uppercased() + s.dropFirst()
    }

    /// "14:05" today, "Yesterday, 14:05", else "12 Dec, 14:05" (the device's time zone and locale).
    static func short(_ date: Date, now: Date = Date(), calendar: Calendar = .current) -> String {
        let time = date.formatted(date: .omitted, time: .shortened)
        if calendar.isDate(date, inSameDayAs: now) {
            return time
        }
        if let y = calendar.date(byAdding: .day, value: -1, to: now), calendar.isDate(date, inSameDayAs: y) {
            return "Yesterday, " + time
        }
        return date.formatted(.dateTime.day().month(.abbreviated)) + ", " + time
    }

    static func full(_ date: Date) -> String {
        date.formatted(.dateTime.weekday(.abbreviated).day().month(.abbreviated).year().hour().minute().second())
    }

    static func after(_ start: Date, _ end: Date) -> String {
        let s = end.timeIntervalSince(start)
        guard s >= 0 else { return "" }
        if s < 120 {
            return String(format: " (after %.0f s)", s)
        }
        return " (after \(Int(s) / 60) min)"
    }
}
