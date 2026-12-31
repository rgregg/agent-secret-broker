import Foundation

/// The choices the approval page used to be the only place for (approver API level 5, a row's `choices`): what the
/// app's full view offers before Approve. Only the keys that apply to the request are set. Every label is the
/// broker's plain text. The broker checks each pick again, exactly as it does for the page's form.
public struct PageChoices: Codable, Equatable, Sendable {
    public struct Option: Codable, Equatable, Sendable, Identifiable {
        public var value: String
        public var label: String
        public var id: String { value }

        public init(value: String, label: String) {
            self.value = value
            self.label = label
        }
    }

    /// A remote command on a host whose key is new or changed: `once`, and `remember` (a new host or port) or
    /// `replace` (a changed key) where the credential can store it; `notOffered` says why not; `replaceConfirm` is
    /// the question asked before a pinned key is replaced.
    public struct ExecHost: Codable, Equatable, Sendable {
        public var options: [Option]
        public var notOffered: String?
        public var replaceConfirm: String?

        public init(options: [Option], notOffered: String? = nil, replaceConfirm: String? = nil) {
            self.options = options
            self.notOffered = notOffered
            self.replaceConfirm = replaceConfirm
        }
    }

    public struct Range: Codable, Equatable, Sendable {
        public var min: Int
        public var max: Int

        public init(min: Int, max: Int) {
            self.min = min
            self.max = max
        }
    }

    /// A session's limits, which may only be shortened: the request's own are the most.
    public struct SessionLimits: Codable, Equatable, Sendable {
        public var ttlS: Range
        public var maxCalls: Range

        public init(ttlS: Range, maxCalls: Range) {
            self.ttlS = ttlS
            self.maxCalls = maxCalls
        }
    }

    public struct Duration: Codable, Equatable, Sendable, Identifiable {
        public var seconds: Int
        public var label: String
        public var id: Int { seconds }

        public init(seconds: Int, label: String) {
            self.seconds = seconds
            self.label = label
        }
    }

    public struct Entry: Codable, Equatable, Sendable, Identifiable {
        public var index: Int
        public var label: String
        public var id: Int { index }

        public init(index: Int, label: String) {
            self.index = index
            self.label = label
        }
    }

    public var execHost: ExecHost?
    public var sessionLimits: SessionLimits?
    /// A plan: the requested length first, then the standard shorter ones.
    public var planDurations: [Duration]?
    /// A guidance or policy proposal's entries; at least one is applied.
    public var entries: [Entry]?
    /// The question asked instead of the review's when only some entries are picked.
    public var applyConfirm: String?
    /// A policy proposal: "" keeps each entry's own expiry, a number of days only shortens it.
    public var rulesExpiry: [Option]?

    public init(execHost: ExecHost? = nil, sessionLimits: SessionLimits? = nil, planDurations: [Duration]? = nil,
                entries: [Entry]? = nil, applyConfirm: String? = nil, rulesExpiry: [Option]? = nil) {
        self.execHost = execHost
        self.sessionLimits = sessionLimits
        self.planDurations = planDurations
        self.entries = entries
        self.applyConfirm = applyConfirm
        self.rulesExpiry = rulesExpiry
    }

    public var isEmpty: Bool {
        execHost == nil && sessionLimits == nil && (planDurations ?? []).isEmpty && (entries ?? []).isEmpty
            && (rulesExpiry ?? []).isEmpty
    }
}

/// What the approver picked in the full view, starting from the page's most literal choice (approve once, the
/// request's own limits and length, every entry with its own expiry). Only what differs from that is sent.
public struct ChoicePicks: Equatable, Sendable {
    public var execHost: String
    public var ttlS: Int?
    public var maxCalls: Int?
    public var planGrantedS: Int?
    public var apply: Set<Int>
    public var rulesExpiry: String

    public init(_ c: PageChoices?) {
        execHost = "once"
        ttlS = c?.sessionLimits?.ttlS.max
        maxCalls = c?.sessionLimits?.maxCalls.max
        planGrantedS = c?.planDurations?.first?.seconds
        apply = Set((c?.entries ?? []).map(\.index))
        rulesExpiry = ""
    }

    /// The picked entries the request offers (a pick it no longer offers is dropped).
    public func picked(_ c: PageChoices) -> Set<Int> {
        apply.intersection((c.entries ?? []).map(\.index))
    }

    /// Only some of the entries are picked.
    public func partial(_ c: PageChoices) -> Bool {
        let all = Set((c.entries ?? []).map(\.index))
        return !all.isEmpty && picked(c) != all
    }

    /// Replacing the pinned key is picked, offered, and has the broker's question to ask first (without it, it
    /// is never sent).
    func replacing(_ c: PageChoices) -> Bool {
        guard execHost == "replace", let ex = c.execHost, ex.options.contains(where: { $0.value == "replace" })
        else { return false }
        return !(ex.replaceConfirm ?? "").isEmpty
    }

    /// Whether these picks can be approved: at least one offered entry when there are entries, and a host-key
    /// pick the request offers.
    public func valid(_ c: PageChoices) -> Bool {
        let entriesOK = (c.entries ?? []).isEmpty || !picked(c).isEmpty
        let hostOK = execHost == "once" || (execHost == "replace" ? replacing(c)
            : c.execHost?.options.contains(where: { $0.value == execHost }) ?? false)
        return entriesOK && hostOK
    }

    /// The `/decide` body's `choices`: only what differs from the page's most literal choice (empty: none).
    public func wire(_ c: PageChoices) -> [String: Any] {
        var out: [String: Any] = [:]
        if execHost == "replace" {
            if replacing(c) {
                out["exec_host"] = "replace"
                out["confirm_replace"] = true       // the dialog asked `replaceConfirm` (`questions`)
            }
        } else if let ex = c.execHost, execHost != "once", ex.options.contains(where: { $0.value == execHost }) {
            out["exec_host"] = execHost
        }
        if let lim = c.sessionLimits {
            var l: [String: Any] = [:]
            if let t = ttlS, t != lim.ttlS.max, t >= lim.ttlS.min, t <= lim.ttlS.max {
                l["ttl_s"] = t
            }
            if let m = maxCalls, m != lim.maxCalls.max, m >= lim.maxCalls.min, m <= lim.maxCalls.max {
                l["max_calls"] = m
            }
            if !l.isEmpty {
                out["session_limits"] = l
            }
        }
        if let durs = c.planDurations, let s = planGrantedS, s != durs.first?.seconds,
           durs.contains(where: { $0.seconds == s }) {
            out["plan_granted_s"] = s
        }
        if partial(c), !picked(c).isEmpty {
            out["apply"] = picked(c).sorted()
        }
        if let ex = c.rulesExpiry, !rulesExpiry.isEmpty, ex.contains(where: { $0.value == rulesExpiry }) {
            out["rules_expiry"] = rulesExpiry
        }
        return out
    }

    /// The questions to ask before approving with these picks: the review's own, except that replacing a pinned
    /// key asks `replaceConfirm` and picking only some entries asks `applyConfirm` in its place (both, should both
    /// apply; `confirmed: true` answers either, as on the page).
    public func questions(_ c: PageChoices?, review: Review?) -> [String] {
        var asked: [String] = []
        if let c, replacing(c), let q = c.execHost?.replaceConfirm {
            asked.append(q)
        }
        if let c, partial(c), let q = c.applyConfirm, !q.isEmpty {
            asked.append(q)
        }
        if asked.isEmpty, let q = review?.confirm {
            asked.append(q)
        }
        return asked.filter { !$0.isEmpty }
    }

    /// The Approve button's title for these picks: the host-key option's own words ("Approve and remember"), or
    /// "Apply N of M" for some of a proposal's entries; else `fallback` (the review's label).
    public func approveLabel(_ c: PageChoices?, fallback: String) -> String {
        guard let c else { return fallback }
        if execHost != "once", let o = c.execHost?.options.first(where: { $0.value == execHost }) {
            return o.label
        }
        if partial(c) {
            return "Apply \(picked(c).count) of \((c.entries ?? []).count)"
        }
        return fallback
    }
}

extension PageChoices {
    /// A session's time limit as the approver reads it: whole minutes or hours when it is one, else minutes and
    /// seconds (never rounded down, so the label is never shorter than what is approved).
    public static func ttlLabel(_ seconds: Int) -> String {
        if seconds < 60 {
            return "\(seconds) s"
        }
        if seconds % 3600 == 0 {
            return "\(seconds / 3600) hr"
        }
        if seconds % 60 == 0 {
            return "\(seconds / 60) min"
        }
        return "\(seconds / 60) min \(seconds % 60) s"
    }
}

/// The picks with what the broker offered them from: what an approval from the full view sends (`APIClient.decide`).
public struct PickedChoices: Equatable, Sendable {
    public var picks: ChoicePicks
    public var offered: PageChoices

    public init(_ picks: ChoicePicks, offered: PageChoices) {
        self.picks = picks
        self.offered = offered
    }

    /// The `/decide` body's `choices`.
    public var wire: [String: Any] { picks.wire(offered) }
}
