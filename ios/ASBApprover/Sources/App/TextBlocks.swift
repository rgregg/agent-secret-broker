import SwiftUI
import UIKit
import ASBApproverKit

// Every string here may come from a request and is shown with `Text(verbatim:)` only.

/// The type for commands, scripts, URLs and bodies: the system font's monospaced design at the subheadline size,
/// following Dynamic Type. Everything else uses the system font.
enum CodeFont {
    /// 15 points at the default text size (the subheadline style's), scaled with Dynamic Type.
    static var uiFont: UIFont {
        UIFontMetrics(forTextStyle: .subheadline).scaledFont(for: .monospacedSystemFont(ofSize: 15, weight: .regular))
    }

    /// `text` as UIKit should draw it: never hyphenated (SwiftUI's Text adds hyphens that are not in a URL or a
    /// command), wrapped at word boundaries and, inside a word too long for the line, between characters.
    static func attributed(_ text: String, truncating: Bool) -> NSAttributedString {
        let p = NSMutableParagraphStyle()
        p.hyphenationFactor = 0
        p.usesDefaultHyphenation = false
        p.lineBreakMode = truncating ? .byTruncatingTail : .byWordWrapping
        return NSAttributedString(string: text, attributes: [.font: uiFont, .foregroundColor: UIColor.label,
                                                             .paragraphStyle: p])
    }
}

/// Monospaced, wrapped, unhyphenated text (a UILabel), cut after `lines` lines when given.
struct CodeLabel: UIViewRepresentable {
    let text: String
    var lines: Int?

    func makeUIView(context: Context) -> UILabel {
        let l = UILabel()
        l.adjustsFontForContentSizeCategory = true
        l.setContentCompressionResistancePriority(.defaultLow, for: .horizontal)
        l.setContentHuggingPriority(.defaultLow, for: .horizontal)
        return l
    }

    func updateUIView(_ l: UILabel, context: Context) {
        l.numberOfLines = lines ?? 0
        l.attributedText = CodeFont.attributed(text, truncating: lines != nil)
        l.accessibilityLabel = text
    }

    func sizeThatFits(_ proposal: ProposedViewSize, uiView: UILabel, context: Context) -> CGSize? {
        let width = proposal.width.map { $0.isFinite ? $0 : CGFloat.greatestFiniteMagnitude } ?? .greatestFiniteMagnitude
        let s = uiView.sizeThatFits(CGSize(width: width, height: .greatestFiniteMagnitude))
        return CGSize(width: proposal.width.flatMap { $0.isFinite ? $0 : nil } ?? s.width, height: ceil(s.height))
    }
}

/// A command, URL, script or body: monospaced, wrapped (never wider than the screen, never hyphenated), cut after
/// `lines` lines with "Show all" opening the whole text on a screen of its own (selectable, with Copy).
struct CodeText: View {
    let text: String
    var title: String = "Full text"
    var lines: Int = 6

    var body: some View {
        VStack(alignment: .leading, spacing: 6) {
            CodeLabel(text: text, lines: Self.isLong(text, lines: lines) ? lines : nil)
                .frame(maxWidth: .infinity, alignment: .leading)
            if Self.isLong(text, lines: lines) {
                NavigationLink {
                    FullTextView(title: title, text: text)
                } label: {
                    Text("Show all")
                        .font(.subheadline)
                }
            }
        }
    }

    /// Whether `text` may not fit in `lines` lines on the narrowest iPhone: more line breaks than that, or more
    /// characters than about `lines` lines of monospaced text hold (36 a line on a 320-point row).
    static func isLong(_ text: String, lines: Int) -> Bool {
        let breaks = text.reduce(0) { $1 == "\n" ? $0 + 1 : $0 }
        return breaks >= lines || text.count > lines * 36
    }
}

/// Selectable, scrollable, unhyphenated monospaced text (a read-only UITextView).
struct SelectableCode: UIViewRepresentable {
    let text: String

    func makeUIView(context: Context) -> UITextView {
        let v = UITextView()
        v.isEditable = false
        v.isSelectable = true
        v.adjustsFontForContentSizeCategory = true
        v.backgroundColor = .clear
        v.textContainerInset = UIEdgeInsets(top: 16, left: 12, bottom: 16, right: 12)
        return v
    }

    func updateUIView(_ v: UITextView, context: Context) {
        v.attributedText = CodeFont.attributed(text, truncating: false)
    }
}

/// A long value on a screen of its own: every character, wrapped, selectable, with a Copy button.
struct FullTextView: View {
    let title: String
    let text: String

    var body: some View {
        SelectableCode(text: text)
            .navigationTitle(Text(verbatim: title))
            .navigationBarTitleDisplayMode(.inline)
            .toolbar {
                ToolbarItem(placement: .topBarTrailing) {
                    Button("Copy") { UIPasteboard.general.string = text }
                }
            }
    }
}

/// Plain text cut after `lines` lines, with Show all / Show less expanding it in place (a model's summary). The
/// button shows only when the text really is cut: the whole text is measured against the space the cut text takes.
struct ExpandableText: View {
    let text: String
    var lines: Int = 4
    @State private var expanded = false
    @State private var truncated = false

    var body: some View {
        VStack(alignment: .leading, spacing: 4) {
            Text(verbatim: text)
                .lineLimit(expanded ? nil : lines)
                .frame(maxWidth: .infinity, alignment: .leading)
                .background(alignment: .topLeading) {
                    if !expanded {
                        // Fits: the whole text fits where the cut one is drawn. Otherwise the second view is chosen.
                        ViewThatFits(in: .vertical) {
                            Text(verbatim: text)
                                .fixedSize(horizontal: false, vertical: true)
                                .hidden()
                                .onAppear { truncated = false }
                            Color.clear
                                .onAppear { truncated = true }
                        }
                    }
                }
            if truncated {
                Button(expanded ? "Show less" : "Show all") { expanded.toggle() }
                    .font(.subheadline)
                    .buttonStyle(.borderless)
            }
        }
        .onAppear {
            #if DEBUG
            if Demo.expandText { expanded = true }
            #endif
        }
    }
}

/// A labelled value, the label above it so a long value keeps the row's whole width.
struct FieldRow: View {
    let label: String
    let value: String
    var code: Bool = false

    var body: some View {
        VStack(alignment: .leading, spacing: 3) {
            Text(verbatim: label)
                .font(.footnote)
                .foregroundStyle(.secondary)
            if code {
                CodeText(text: value, title: label)
            } else {
                Text(verbatim: value)
                    .frame(maxWidth: .infinity, alignment: .leading)
                    .textSelection(.enabled)
            }
        }
        .accessibilityElement(children: .combine)
    }
}

/// One item of a request's details, as the app shows it.
enum DetailItem: Equatable {
    /// A short labelled value (a header, a host, a size).
    case field(String, String)
    /// A block of text worth monospacing (a body, a script, output).
    case code(String, String)
    /// A remark (truncated, withheld, binary).
    case note(String)
}

/// One titled group of detail items (a Form section).
struct DetailGroup: Equatable {
    let title: String
    let items: [DetailItem]
}

/// The masked `details` the broker sends (`request_details.build_view` for a web request, `scripts_view` for run
/// with secret, the retained remote command), as titled groups of fields and text blocks. Keys arrive camelCased
/// (`JSONDecoder.approverAPI`). Anything else falls back to `DetailsText` as one plain block.
enum DetailGroups {
    static func from(_ v: JSONValue) -> [DetailGroup] {
        var out: [DetailGroup] = []
        if case .array(let headers)? = v["headers"] {
            var items: [DetailItem] = headers.compactMap { h in
                guard case .array(let kv) = h, kv.count == 2 else { return nil }
                return .field(string(kv[0]), string(kv[1]))
            }
            if v["headersTruncated"] == .bool(true), let total = int(v["headersTotal"]) {
                items.append(.note("\(total) headers in all; the first \(headers.count) are shown."))
            }
            if !items.isEmpty {
                out.append(DetailGroup(title: "Headers", items: items))
            }
        }
        if let body = v["body"], case .object = body {
            out.append(DetailGroup(title: "Body", items: bodyItems(body, ctype: v["ctype"])))
        }
        if case .array(let scripts)? = v["scripts"] {
            for s in scripts {
                out.append(DetailGroup(title: "Script", items: scriptItems(s)))
            }
        }
        if let exec = v["exec"], case .object = exec {
            out.append(contentsOf: execGroups(exec))
        }
        if out.isEmpty, v != .null {
            let text = DetailsText.render(v).trimmingCharacters(in: .newlines)
            if !text.isEmpty {
                out.append(DetailGroup(title: "Details", items: [.code("", text)]))
            }
        }
        return out
    }

    private static func bodyItems(_ b: JSONValue, ctype: JSONValue?) -> [DetailItem] {
        var items: [DetailItem] = []
        let total = int(b["total"])
        if let ctype, case .string(let c) = ctype, !c.isEmpty {
            items.append(.field("Content type", c))
        }
        switch b["kind"] {
        case .string("binary")?:
            items.append(.note("Binary body" + (total.map { ", \($0) bytes" } ?? "") + ": not shown."))
        case .string("withheld")?:
            items.append(.note("The body looks like it holds a secret, so it is not shown."))
        default:
            if case .string(let text)? = b["text"] {
                items.append(.code(b["formatted"] == .bool(true) ? "Formatted JSON" : "", text))
            }
            if case .array(let warn)? = b["warn"], !warn.isEmpty {
                items.append(.note("Shown exactly as sent: " + warn.map(string).joined(separator: ", ") + "."))
            }
            if b["truncated"] == .bool(true) {
                items.append(.note("Only the start is shown" + (total.map { " (\($0) bytes in all)" } ?? "") + "."))
            }
        }
        return items
    }

    private static func scriptItems(_ s: JSONValue) -> [DetailItem] {
        var items: [DetailItem] = []
        if case .string(let path)? = s["path"] {
            items.append(.field("Path", path))
        }
        if s["stdin"] == .bool(true) {
            items.append(.note("Read from standard input: it cannot be shown."))
            return items
        }
        if case .string(let why)? = s["unreadable"] {
            items.append(.note("Could not be read: " + why + "."))
            return items
        }
        var facts: [String] = []
        if let size = int(s["size"]) {
            facts.append("\(size) bytes")
        }
        if case .string(let sha)? = s["sha256"], !sha.isEmpty {
            facts.append("SHA-256 " + sha)
        }
        if !facts.isEmpty {
            items.append(.field("File", facts.joined(separator: ", ")))
        }
        if case .string(let text)? = s["text"] {
            items.append(.code("", text))
        }
        if s["truncated"] == .bool(true) {
            items.append(.note("Only the start of this script is shown."))
        }
        return items
    }

    private static func execGroups(_ e: JSONValue) -> [DetailGroup] {
        var run: [DetailItem] = []
        if case .string(let host)? = e["host"] {
            run.append(.field("Host", host + (int(e["port"]).map { ":\($0)" } ?? "")))
        }
        if case .string(let fp)? = e["presentedFp"] {
            run.append(.field("Host key", fp))
        }
        if case .string(let script)? = e["script"] {
            let interp: String
            if case .string(let i)? = e["interpreter"] { interp = i } else { interp = "sh" }
            run.append(.code(interp + " script", script))
        } else if case .string(let shown)? = e["shown"] {
            run.append(.code("Command", shown))
        }
        var groups = [DetailGroup(title: "Remote command", items: run)]
        if let res = e["result"], case .object = res {
            var out: [DetailItem] = []
            if let code = int(res["exitCode"]) {
                out.append(.field("Exit status", String(code)))
            } else if case .string(let label)? = res["label"] {
                out.append(.field("Failed", label))
            }
            for (key, label) in [("stdout", "Standard output"), ("stderr", "Standard error")] {
                if case .string(let text)? = res[key], !text.isEmpty {
                    out.append(.code(label, text))
                }
            }
            if res["truncated"] == .bool(true) {
                out.append(.note("The output was cut at the broker's cap."))
            }
            out.append(.note("As the broker returned it to the agent, with credential values masked."))
            groups.append(DetailGroup(title: "Output", items: out))
        }
        return groups
    }

    private static func string(_ v: JSONValue) -> String {
        switch v {
        case .string(let s): return s
        case .number(let n): return n.rounded() == n && abs(n) < 1e15 ? String(Int64(n)) : String(n)
        case .bool(let b): return b ? "true" : "false"
        case .null: return "null"
        case .array, .object: return DetailsText.render(v).trimmingCharacters(in: .newlines)
        }
    }

    private static func int(_ v: JSONValue?) -> Int? {
        if case .number(let n)? = v, n.rounded() == n, abs(n) < 1e15 { return Int(n) }
        return nil
    }
}

/// `details` as Form sections.
struct DetailSections: View {
    let details: JSONValue

    var body: some View {
        ForEach(Array(DetailGroups.from(details).enumerated()), id: \.offset) { _, group in
            Section {
                ForEach(Array(group.items.enumerated()), id: \.offset) { _, item in
                    DetailItemView(item: item, group: group.title)
                }
            } header: {
                Text(verbatim: group.title)
            }
        }
    }
}

struct DetailItemView: View {
    let item: DetailItem
    let group: String

    var body: some View {
        switch item {
        case .field(let label, let value):
            FieldRow(label: label, value: value)
        case .code(let label, let text):
            if label.isEmpty {
                CodeText(text: text, title: group, lines: 10)
            } else {
                VStack(alignment: .leading, spacing: 3) {
                    Text(verbatim: label).font(.footnote).foregroundStyle(.secondary)
                    CodeText(text: text, title: label, lines: 10)
                }
            }
        case .note(let text):
            Text(verbatim: text).font(.footnote).foregroundStyle(.secondary)
        }
    }
}
