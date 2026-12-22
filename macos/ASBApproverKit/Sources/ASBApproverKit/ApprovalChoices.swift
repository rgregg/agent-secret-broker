import Foundation

/// The approval card's settings as chips (the iOS app): **How long** (Once, each offered duration, Always) and,
/// for a duration, **Covers** (each grant kind offered for it, in the broker's words). The chips only ever compose
/// a decision the request's `actions` offers.
public struct ApprovalChoices: Equatable, Sendable {
    public enum Duration: Hashable, Sendable, Identifiable {
        case once
        case minutes(Int)
        case always
        case alwaysScript

        public var id: String {
            switch self {
            case .once: return "once"
            case .minutes(let m): return "m\(m)"
            case .always: return "always"
            case .alwaysScript: return "always_script"
            }
        }

        /// The chip's text.
        public var label: String {
            switch self {
            case .once: return "Once"
            case .minutes(let m): return Self.short(m)
            case .always: return "Always"
            case .alwaysScript: return "Always (script)"
            }
        }

        static func short(_ minutes: Int) -> String {
            if minutes % 1440 == 0 { return "\(minutes / 1440) d" }
            if minutes % 60 == 0 { return "\(minutes / 60) hr" }
            return "\(minutes) min"
        }
    }

    public let request: PendingRequest
    /// Once first (when Approve is offered), then the offered minutes, shortest first, then Always variants.
    public let durations: [Duration]

    public init(request: PendingRequest) {
        self.request = request
        var out: [Duration] = []
        if request.actions.contains(.approve) {
            out.append(.once)
        }
        let minutes = Set(request.grantOptions.flatMap(\.minutes)).sorted()
        out += minutes.map { Duration.minutes($0) }
        if request.actions.contains(.always) {
            out.append(.always)
        }
        if request.actions.contains(.alwaysScript) {
            out.append(.alwaysScript)
        }
        durations = out
    }

    /// The chips picked when the card opens (design v2): the broker's default grant ("Allow for N min": the
    /// approver's last duration, option 3 else 2) when it offers one, else Once (else the first duration).
    public var initialSelection: (duration: Duration, coverID: String?) {
        if let g = request.defaultGrant, case .grant(let kind, let m) = g, durations.contains(.minutes(m)),
           let cover = covers(for: .minutes(m)).first(where: { $0.kind == kind }) {
            return (.minutes(m), cover.id)
        }
        return (durations.first ?? .once, nil)
    }

    /// The grant kinds offered for `duration`, narrowest first; empty for Once and Always.
    public func covers(for duration: Duration) -> [GrantOption] {
        guard case .minutes(let m) = duration else { return [] }
        return request.grantOptions.filter { $0.minutes.contains(m) }
    }

    /// The decision the chips stand for, or nil when that combination is not offered.
    public func decision(_ duration: Duration, cover: GrantOption?) -> Decision? {
        let d: Decision
        switch duration {
        case .once: d = .approve
        case .always: d = .always
        case .alwaysScript: d = .alwaysScript
        case .minutes(let m):
            guard let cover, cover.minutes.contains(m) else { return nil }
            d = .grant(kind: cover.kind, minutes: m)
        }
        return request.actions.contains(d) ? d : nil
    }

    /// The Approve button's text for those chips.
    public func buttonTitle(_ duration: Duration, cover: GrantOption?) -> String {
        switch duration {
        case .once: return request.approveLabel == "Approve" ? "Approve once" : request.approveLabel
        case .minutes(let m):
            // Option 3 covers more than this request, so it does not say "Approve" (the web card's words).
            switch cover?.kind {
            case .some(.any): return "Approve anything for \(Self.long(m))"
            case .some(.root): return "Approve every root command for \(Self.long(m))"
            case .some(.host): return "Approve every command on this host for \(Self.long(m))"
            case .some(.exact): return "Approve this request for \(Self.long(m))"
            default: return "Allow for \(Self.long(m))"
            }
        case .always: return "Always approve…"
        case .alwaysScript: return "Always approve this script…"
        }
    }

    /// What the approval covers, in a sentence under the button (plain text; the broker's words for the kind).
    public func explanation(_ duration: Duration, cover: GrantOption?) -> String {
        switch duration {
        case .once: return "Approves this request only. Nothing is remembered."
        case .minutes(let m):
            guard let cover else { return "" }
            return "Approves this request, and for \(Self.long(m)) also \(cover.label), without asking."
        case .always: return "Approves this request and every later matching one, without asking."
        case .alwaysScript: return "Approves this request and every later one from this script, without asking."
        }
    }

    public static func long(_ minutes: Int) -> String {
        if minutes % 1440 == 0 {
            let days = minutes / 1440
            return days == 1 ? "1 day" : "\(days) days"
        }
        if minutes % 60 == 0 {
            let hours = minutes / 60
            return hours == 1 ? "1 hour" : "\(hours) hours"
        }
        return minutes == 1 ? "1 minute" : "\(minutes) minutes"
    }
}

/// Settings the iOS app shares with its Notification Service Extension through their app group: where the broker
/// is, and which registered device this is. No secrets (the tokens stay in the app's Keychain).
public struct SharedSettings {
    public let defaults: UserDefaults

    public init(defaults: UserDefaults) {
        self.defaults = defaults
    }

    /// The app group named by the bundle's `ASBAppGroup` Info.plist key; nil when it is missing or unusable.
    public init?(bundle: Bundle) {
        guard let group = bundle.object(forInfoDictionaryKey: "ASBAppGroup") as? String, !group.isEmpty,
              !group.hasPrefix("$("), let d = UserDefaults(suiteName: group) else { return nil }
        defaults = d
    }

    /// The broker's client API URL (the one the app signed in at); receipts are posted there.
    public var brokerURL: URL? {
        get { defaults.string(forKey: "brokerURL").flatMap(URL.init(string:)) }
        nonmutating set { defaults.set(newValue?.absoluteString, forKey: "brokerURL") }
    }

    /// The broker's id for this iPhone's registration.
    public var deviceID: String? {
        get { defaults.string(forKey: "deviceID") }
        nonmutating set { defaults.set(newValue, forKey: "deviceID") }
    }
}
