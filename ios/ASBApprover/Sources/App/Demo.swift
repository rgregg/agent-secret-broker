#if DEBUG
import Foundation
import SwiftUI
import ASBApproverKit

/// Fixed data for screenshots and layout checks, in Debug builds only: launch with `-ASBDemo <screen>` (`list`,
/// `request`, `requestExpanded`, `requestAdvanced`, `requestError`, `history`, `historyDetail`, `settings`) and the
/// app shows that screen with these requests, without a broker or a sign-in. Release builds (TestFlight) do not
/// contain it.
///
/// A request opened from a notification on a slow network: `requestLoading` (still fetching), `requestSlow` (fetching
/// for a while), `requestFailed` (the fetch timed out: Try again), `requestGone` (fetched: expired or handled),
/// `requestDelayed` (a demo fetch that answers after `delayedSeconds`, then shows the request), and `listLoading`
/// (the list before its first page).
@MainActor
enum Demo {
    static var isOn = false
    /// Expandable text starts expanded (screen `requestExpanded`).
    static var expandText = false
    /// The request screen's Advanced starts open (screen `requestAdvanced`).
    static var expandAdvanced = false
    /// The list opens its Settings sheet (screen `settings`).
    static var openSettings = false
    /// The screen asked for, for `lookUp`.
    static var screen = "list"
    /// How long the `requestDelayed` demo fetch takes.
    static let delayedSeconds: UInt64 = 6

    /// Starts demo mode when the launch arguments ask for it. True when it did.
    static func start(_ model: AppModel) -> Bool {
        let args = ProcessInfo.processInfo.arguments
        guard let i = args.firstIndex(of: "-ASBDemo") else { return false }
        let screen = i + 1 < args.count ? args[i + 1] : "list"
        isOn = true
        self.screen = screen
        model.brokerURLText = "https://broker.example"
        model.state = .ready
        model.requests = pending
        model.listVersion = 1
        model.grants = grants
        model.brokerSendsPush = true
        model.deviceID = devices[0].id
        model.devices = devices
        model.loadHistory()
        switch screen {
        case "request": model.path = [.request(pending[0].id)]
        case "requestExpanded":
            expandText = true
            model.path = [.request(pending[0].id)]
        case "requestAdvanced":
            expandAdvanced = true
            model.path = [.request(pending[0].id)]
        case "requestError":
            model.decideError = "The decision may not have reached the broker: Couldn't reach the broker. "
                + "Away from home, connect Tailscale."
            model.path = [.request(pending[0].id)]
        case "history": model.path = [.allHistory]
        case "historyDetail": model.path = [.history(history[0].id)]
        case "settings":
            openSettings = true
            model.path = []
        case "requestLoading", "requestSlow", "requestFailed", "requestGone", "requestDelayed":
            model.open(arriving.id, preview: arrivingPreview)
        case "listLoading":
            model.requests = []
            model.grants = []
            model.listVersion = nil
            model.path = []
        default: model.path = []
        }
        return true
    }

    static let now = Date().timeIntervalSince1970

    /// The demo fetch for a request screen opened from a notification (`AppModel.lookUp`), per screen.
    static func lookUp(_ model: AppModel, _ id: String) async -> PendingPage? {
        switch screen {
        case "requestLoading":
            return nil              // never answers: the screen stays "Loading request…"
        case "requestSlow":
            model.lookups[id] = .running(slow: true)
            return nil
        case "requestFailed":
            model.lookups[id] = .failed(AppModel.describeFetch(URLError(.timedOut)))
            return nil
        case "requestDelayed":
            // Loading, then slow after `ListFetch.slowAfter` (as a real fetch), then the request.
            let slowAfter = UInt64(ListFetch.slowAfter * 1_000_000_000)
            try? await Task.sleep(nanoseconds: slowAfter)
            model.lookups[id] = .running(slow: true)
            try? await Task.sleep(nanoseconds: delayedSeconds * 1_000_000_000 - slowAfter)
            let page = PendingPage(version: (model.listVersion ?? 0) + 1, requests: pending + [arriving],
                                   grants: grants)
            model.requests = page.requests
            model.listVersion = page.version
            model.lookups[id] = .done(version: page.version)
            return page
        default:                    // requestGone, and Check again: the list shown does not have it
            model.lookups[id] = .done(version: model.listVersion ?? 0)
            return nil
        }
    }

    /// The request a notification announced (`requestLoading` and the like); `requestDelayed` loads it.
    static let arriving = PendingRequest(
        id: "demo-arriving", mode: "http", created: now - 3, expires: now + 297, credentials: ["home-assistant"],
        client: .init(name: "voice", id: "c-5e10"), summary: "Turns off the living room lights.",
        risk: .init(level: "low", reasons: ["changes a device's state (POST)"]),
        target: "POST https://ha.example/api/services/light/turn_off",
        notified: true, bannerActions: [.deny, .approve],
        actions: [.deny, .approve, .grant(kind: .risk, minutes: 15), .always(kind: .risk)],
        prompt: .init(credential: "home-assistant", description: "Turns off the living room lights.",
                      short: "Turns off the living room lights.", ai: true, risk: "low", machine: "voice (kitchen-pi)"),
        defaultMinutes: 15)

    /// What its notification said (the broker's APNs alert).
    static let arrivingPreview = NotificationPreview(title: "home-assistant", subtitle: "Low risk · voice (kitchen-pi)",
                                                     body: "AI: Turns off the living room lights.")

    static let pending: [PendingRequest] = [
        PendingRequest(
            id: "demo-pending-1", mode: "http", created: now - 40, expires: now + 260, credentials: ["github-pat"],
            client: .init(name: "claude on build-server-01", id: "c-7f3a"),
            summary: "Posts a review comment on pull request 1234 that asks for the failing integration test to be "
                + "fixed before merging. The comment quotes the failing assertion and the last 20 lines of the CI log, "
                + "and marks the review as requesting changes, which blocks the merge until it is resolved.",
            summarySource: "model",
            risk: .init(level: "medium", reasons: ["writes to a repository (POST)",
                                                   "the model rated it medium: it changes shared state"]),
            target: "POST https://api.github.com/repos/example-org/a-rather-long-repository-name/pulls/1234/reviews"
                + "/comments?per_page=100&include_resolved_threads=false",
            details: .object([
                "headers": .array([.array([.string("Authorization"), .string("Bearer {{GITHUB_TOKEN}}")]),
                                   .array([.string("Accept"), .string("application/vnd.github+json")]),
                                   .array([.string("X-GitHub-Api-Version"), .string("2022-11-28")])]),
                "headersTotal": .number(3), "headersTruncated": .bool(false), "ctype": .string("application/json"),
                "body": .object(["kind": .string("text"), "total": .number(212), "formatted": .bool(true),
                                 "truncated": .bool(false),
                                 "text": .string("{\n  \"body\": \"The integration test test_upload_resumes_after_"
                                                 + "network_drop fails on main; please fix it before merging.\",\n"
                                                 + "  \"event\": \"REQUEST_CHANGES\"\n}")]),
            ]),
            notified: true, bannerActions: [.deny, .approve],
            actions: [.deny, .approve, .grant(kind: .risk, minutes: 15), .grant(kind: .risk, minutes: 60),
                      .grant(kind: .any, minutes: 15), .always(kind: .risk), .always(kind: .any)],
            browserUrl: URL(string: "https://broker.example/a/demo"),
            grantLabels: ["risk": "web requests with github-pat rated medium or lower",
                          "any": "everything on github-pat, at any risk level"],
            grantConfirm: ["any": "Approve everything on github-pat for 15 minutes, at any risk level?"],
            prompt: .init(credential: "github-pat",
                          description: "Posts a review comment on pull request 1234 that asks for the failing "
                            + "integration test to be fixed before merging, and marks the review as requesting changes.",
                          short: "Posts a review comment on pull request 1234 asking for the failing test to be fixed.",
                          ai: true, risk: "medium", machine: "claude on build-server-01 (build-server-01)"),
            defaultMinutes: 15, defaultGrant: .grant(kind: .risk, minutes: 15),
            alwaysLabels: ["risk": "web requests with github-pat rated medium or lower, from now on",
                           "any": "everything on github-pat, from now on"],
            alwaysConfirm: ["risk": "Always approve web requests with github-pat rated medium or lower?",
                            "any": "Always approve everything on github-pat, at any risk level?"],
            quick: Quick(primary: .init(action: "grant:risk:15", label: "Allow for 15 min"))),
        PendingRequest(
            id: "demo-pending-2", mode: "exec", created: now - 12, expires: now + 288, credentials: ["agent-ssh"],
            client: .init(name: "codex", id: "c-91bd"), summary: "Restarts the nginx service on the NAS.",
            risk: .init(level: "high", reasons: ["runs a command that changes a service"]),
            target: "Run on nas.lan as ryan: sudo systemctl restart nginx && journalctl -u nginx --since '-5 min'",
            notified: true, bannerActions: [.deny, .approve], actions: [.deny, .approve],
            prompt: .init(credential: "agent-ssh", description: "Restarts the nginx service on the NAS.",
                          short: "Restarts the nginx service on the NAS.", ai: true, risk: "high",
                          machine: "codex (laptop)"),
            defaultMinutes: 15),
    ]

    static let grants: [ActiveGrant] = [
        ActiveGrant(id: "demo-g1", kind: "ceiling", covers: "web requests with github-pat rated medium or lower",
                    credentials: ["github-pat"], client: "c-7f3a", clientName: "claude on build-server-01",
                    minutes: 15, until: Int(now) + 11 * 60),
        ActiveGrant(id: "demo-g2", kind: "exact", covers: "this exact request: GET https://ha.example/api/states",
                    credentials: ["home-assistant"], client: "c-5e10", clientName: "voice", minutes: 60,
                    until: Int(now) + 52 * 60),
    ]

    static let devices: [RegisteredDevice] = [
        RegisteredDevice(id: "demo-dev-1", name: AppModel.deviceKind + " 3F2A", environment: "sandbox",
                         created: now - 86_400, lastOk: now - 40, lastReceipt: now - 39),
        RegisteredDevice(id: "demo-dev-2", name: AppModel.deviceKind == "iPad" ? "iPhone 91BD" : "iPad 91BD",
                         environment: "production", created: now - 400_000, lastOk: now - 3_900,
                         lastReceipt: now - 3_899),
    ]

    static let history: [HistoryEntry] = [
        HistoryEntry(id: "demo-h1", mode: "http", modeLabel: "web request", credentials: ["github-pat"],
                     what: "GET https://api.github.com/repos/example-org/a-rather-long-repository-name/actions/runs?...",
                     outcome: "approved", risk: "low", client: .init(name: "claude on build-server-01", id: "c-7f3a"),
                     summary: "Lists the latest CI runs of the repository.", requested: now - 300, decided: now - 291,
                     decidedBy: "app:ryan", channel: "the approver app", scope: "for 15 min: this exact request"),
        HistoryEntry(id: "demo-h2", mode: "exec", modeLabel: "remote command", credentials: ["agent-ssh"],
                     what: "run on nas.lan: df -h /volume1 /volume2 && zpool status -x", outcome: "denied",
                     risk: "medium", client: .init(name: "codex", id: "c-91bd"), requested: now - 3_900,
                     decided: now - 3_870, decidedBy: "app:ryan", channel: "the approver app", scope: "denied"),
        HistoryEntry(id: "demo-h3", mode: "env", modeLabel: "run with secret", credentials: ["openai", "anthropic"],
                     what: "env", outcome: "expired", risk: "medium", client: .init(name: "laptop", id: "c-02aa"),
                     requested: now - 8_000, decided: now - 7_700, scope: "nobody answered: it expired"),
        HistoryEntry(id: "demo-h6", mode: "http", modeLabel: "web request", credentials: ["unifi"],
                     what: "GET https://unifi.example/proxy/network/api/s/default/stat/sta", outcome: "failed",
                     risk: "low", client: .init(name: "homebot", id: "c-4b77"), requested: now - 20_000,
                     decided: now - 19_990, decidedBy: "app:ryan", channel: "the approver app", scope: "once"),
        HistoryEntry(id: "demo-h4", mode: "http", modeLabel: "web request", credentials: ["home-assistant"],
                     what: "POST https://ha.example/api/services/light/turn_off", outcome: "auto-approved",
                     risk: "low", client: .init(name: "voice", id: "c-5e10"), requested: now - 90_000,
                     decided: now - 90_000, decidedBy: "standing approval (always, any method), grant 3f2a91c0",
                     scope: "auto-approved, nobody was asked"),
        HistoryEntry(id: "demo-h5", mode: "sudo", modeLabel: "root command", credentials: [],
                     what: "run as root: /usr/sbin/resize2fs /dev/sda1", outcome: "approved", risk: "high",
                     client: .init(name: "claude", id: "c-7f3a"), requested: now - 200_000, decided: now - 199_950,
                     decidedBy: "ryan", channel: "the approval site", scope: "once"),
    ]

    private static func opt(_ v: Any?) -> Any { v ?? NSNull() }

    static func detail(_ id: String) -> HistoryDetail? {
        guard let e = history.first(where: { $0.id == id }) else { return nil }
        let client: [String: Any] = ["name": e.client?.name ?? "", "id": e.client?.id ?? ""]
        let request: [String: Any] = ["label": e.mode == "http" ? "Request" : "Command", "value": e.what ?? "",
                                      "code": true]
        var fields: [[String: Any]] = [request]
        if e.mode == "http" {
            fields.append(["label": "Source (claimed by the client)", "value": "claude-code/2.3 (build-server-01)"])
            fields.append(["label": "Why this rating", "value": "a read of public CI metadata; the model rated it low"])
            fields.append(["label": "Upstream HTTP status", "value": "200"])
        }
        let headers: [[String]] = [["Authorization", "Bearer {{GITHUB_TOKEN}}"], ["Accept", "application/vnd.github+json"]]
        var details: [String: Any] = ["headers": headers, "headers_total": 2, "headers_truncated": false]
        details["ctype"] = NSNull()
        details["body"] = NSNull()
        let t0 = e.requested
        let t1 = e.decided ?? e.requested
        let events: [(String, Double)] = [("requested", t0), ("assessed", t0 + 2), ("notified", t0 + 2),
                                          ("decided", t1), (e.outcome, t1), ("delivered", t1 + 1)]
        let timeline: [[String: Any]] = events.map { ["event": $0.0, "ts": $0.1] }
        var obj: [String: Any] = [:]
        obj["id"] = e.id
        obj["mode"] = e.mode
        obj["mode_label"] = e.modeLabel ?? e.mode
        obj["credentials"] = e.credentials
        obj["what"] = e.what ?? ""
        obj["outcome"] = e.outcome
        obj["risk"] = opt(e.risk)
        obj["client"] = client
        obj["summary"] = opt(e.summary)
        obj["requested"] = e.requested
        obj["decided"] = opt(e.decided)
        obj["decided_by"] = opt(e.decidedBy)
        obj["channel"] = opt(e.channel)
        obj["scope"] = opt(e.scope)
        obj["fields"] = fields
        if e.mode == "http" {
            obj["details"] = details
        } else {
            obj["details"] = NSNull()
        }
        obj["details_note"] = NSNull()
        obj["timeline"] = timeline
        guard let data = try? JSONSerialization.data(withJSONObject: obj) else { return nil }
        return try? JSONDecoder.approverAPI().decode(HistoryDetail.self, from: data)
    }

    // MARK: - The expanded notification (the Content extension's view)

    /// `-ASBDemo expanded` (an HTTP request), `expandedExec` (a remote command with its review and host
    /// approvals), `expandedLoading`, `expandedSettled`: the expanded notification's view with its buttons, drawn as
    /// iOS draws them, for screenshots (a real one needs a push and a long press).
    static func expandedState() -> ExpandedState? {
        let args = ProcessInfo.processInfo.arguments
        guard let i = args.firstIndex(of: "-ASBDemo"), i + 1 < args.count else { return nil }
        switch args[i + 1] {
        case "expanded": return .ready(expandedHTTP, ExpandedPrompt.actions(for: expandedHTTP))
        case "expandedExec": return .ready(execRequest, ExpandedPrompt.actions(for: execRequest))
        case "expandedLoading": return .loading
        case "expandedSettled": return .settled(status: "approved")
        default: return nil
        }
    }

    /// The first pending request with a URL and body short enough to be shown whole (and so approved) in the
    /// notification; the list's own is longer and is read in the app.
    static let expandedHTTP: PendingRequest = {
        var r = pending[0]
        r.target = "POST https://api.github.com/repos/example-org/app/pulls/1234/reviews"
        r.targetComplete = true             // the broker says this target, with its details, is all of it
        r.details = .object([
            "headers": .array([.array([.string("Authorization"), .string("Bearer {{GITHUB_TOKEN}}")])]),
            "headersTotal": .number(1), "headersTruncated": .bool(false), "ctype": .string("application/json"),
            "body": .object(["kind": .string("text"), "total": .number(28), "formatted": .bool(false),
                             "truncated": .bool(false),
                             "text": .string("{\"event\": \"REQUEST_CHANGES\"}")]),
        ])
        return r
    }()

    static let execRequest = PendingRequest(
        id: "demo-pending-3", mode: "exec", created: now - 8, expires: now + 292, credentials: ["agent-ssh"],
        client: .init(name: "codex", id: "c-91bd"), summary: "Restarts the nginx service on the NAS.",
        risk: .init(level: "medium", reasons: ["restarts a service"]),
        target: "run on nas (nas.lan) as ryan: sudo systemctl restart nginx",
        notified: true, bannerActions: [.deny],
        actions: [.deny, .approve, .grant(kind: .risk, minutes: 15), .grant(kind: .risk, minutes: 60),
                  .grant(kind: .risk, minutes: 240)],
        review: Review(text: "Run on nas (nas.lan:22) as ryan:\nsudo systemctl restart nginx",
                       digest: String(repeating: "a", count: 64)),
        grantLabels: ["risk": "remote commands on nas.lan as ryan rated medium or lower"],
        prompt: .init(credential: "agent-ssh", description: "Restarts the nginx service on the NAS.",
                      short: "Restarts the nginx service on the NAS.", ai: true, risk: "medium",
                      machine: "codex (laptop)"),
        defaultMinutes: 15,
        // a level-4 broker's quick prompt for a reviewed kind: Approve, answering the review
        quick: Quick(primary: .init(action: "approve", label: "Approve", reviewed: String(repeating: "a", count: 64))))
}

/// The expanded notification as the demo shows it: the extension's view in a notification card, the push's text
/// above it while loading, and the buttons below as iOS lists them.
struct ExpandedDemoView: View {
    @StateObject private var model: ExpandedModel

    init(state: ExpandedState) {
        let m = ExpandedModel()
        m.header = .init(title: "github-pat", subtitle: "Medium risk · claude on build-server-01",
                         body: "AI: Posts a review comment on pull request 1234 asking for the failing test to be fixed.")
        m.state = state
        _model = StateObject(wrappedValue: m)
    }

    private var actions: [ExpandedAction] {
        if case .ready(_, let a) = model.state { return a }
        if case .loading = model.state {
            return [ExpandedAction(kind: .decide(.approve), title: "Allow 15 min"),
                    ExpandedAction(kind: .decide(.deny), title: "Deny")]
        }
        return []
    }

    var body: some View {
        ZStack {
            LinearGradient(colors: [Color(red: 0.20, green: 0.28, blue: 0.45), Color(red: 0.45, green: 0.30, blue: 0.40)],
                           startPoint: .top, endPoint: .bottom)
                .ignoresSafeArea()
            ScrollView {
                VStack(spacing: 10) {
                    VStack(alignment: .leading, spacing: 0) {
                        HStack(spacing: 8) {
                            Image(systemName: "checkmark.shield.fill").foregroundStyle(Color.accentColor)
                            Text("ASB APPROVER").font(.caption.weight(.semibold)).foregroundStyle(.secondary)
                            Spacer()
                            Text("now").font(.caption).foregroundStyle(.secondary)
                        }
                        .padding(.horizontal, 16)
                        .padding(.top, 12)
                        ExpandedView(model: model)
                    }
                    .background(RoundedRectangle(cornerRadius: 22).fill(.regularMaterial))
                    if !actions.isEmpty {
                        VStack(spacing: 0) {
                            ForEach(Array(actions.enumerated()), id: \.offset) { i, a in
                                if i > 0 { Divider() }
                                Text(verbatim: a.title)
                                    .font(.body)
                                    .foregroundStyle(a.destructive ? Color.red : Color.primary)
                                    .frame(maxWidth: .infinity, alignment: .leading)
                                    .padding(.horizontal, 16)
                                    .padding(.vertical, 12)
                            }
                        }
                        .background(RoundedRectangle(cornerRadius: 16).fill(.regularMaterial))
                    }
                }
                .frame(maxWidth: 540)
                .padding(.horizontal, 12)
                .padding(.vertical, 24)
                .frame(maxWidth: .infinity)
            }
        }
    }
}
#endif
