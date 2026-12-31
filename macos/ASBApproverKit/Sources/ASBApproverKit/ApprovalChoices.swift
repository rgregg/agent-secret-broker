import Foundation

/// The full view's approval settings as chips (the iOS app; the Mac's popover uses the same): **How long** (Once,
/// each offered duration, Always) and, for a duration or Always, **Covers** (each kind offered for it, in the
/// broker's words: up to this rating, or everything on the credential). The chips only ever compose a decision the
/// request's `actions` offers.
public struct ApprovalChoices: Equatable, Sendable {
    public enum Duration: Hashable, Sendable, Identifiable {
        case once
        case minutes(Int)
        case always

        public var id: String {
            switch self {
            case .once: return "once"
            case .minutes(let m): return "m\(m)"
            case .always: return "always"
            }
        }

        /// The chip's text.
        public var label: String {
            switch self {
            case .once: return "Once"
            case .minutes(let m): return Self.short(m)
            case .always: return "Always"
            }
        }

        static func short(_ minutes: Int) -> String {
            if minutes % 1440 == 0 { return "\(minutes / 1440) d" }
            if minutes % 60 == 0 { return "\(minutes / 60) hr" }
            return "\(minutes) min"
        }
    }

    public let request: PendingRequest
    /// Once first (when Approve is offered), then the offered minutes, shortest first, then Always.
    public let durations: [Duration]

    public init(request: PendingRequest) {
        self.request = request
        var out: [Duration] = []
        if request.actions.contains(.approve) {
            out.append(.once)
        }
        let minutes = Set(request.grantOptions.flatMap(\.minutes)).sorted()
        out += minutes.map { Duration.minutes($0) }
        if !request.alwaysOptions.isEmpty {
            out.append(.always)
        }
        durations = out
    }

    /// The chips picked when the card opens: the broker's default grant ("Allow for N min" up to this rating, at
    /// the approver's last duration) when it offers one, else Once (else the first duration). Never `any`, an
    /// Always or a root grant: the broker leaves those out of the default.
    public var initialSelection: (duration: Duration, coverID: String?) {
        if let g = request.defaultGrant, case .grant(let kind, let m) = g, durations.contains(.minutes(m)),
           let cover = covers(for: .minutes(m)).first(where: { $0.kind == kind }) {
            return (.minutes(m), cover.id)
        }
        return (durations.first ?? .once, nil)
    }

    /// The kinds offered for `duration`, narrowest first; empty for Once.
    public func covers(for duration: Duration) -> [GrantOption] {
        switch duration {
        case .once: return []
        case .minutes(let m): return request.grantOptions.filter { $0.minutes.contains(m) }
        case .always: return request.alwaysOptions
        }
    }

    /// The decision the chips stand for, or nil when that combination is not offered.
    public func decision(_ duration: Duration, cover: GrantOption?) -> Decision? {
        let d: Decision
        switch duration {
        case .once: d = .approve
        case .always:
            guard let kind = cover?.kind else { return nil }
            d = .always(kind: kind)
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
            // Everything on the credential covers more than this request, so it does not say "Allow" (the web
            // card's words).
            return cover?.kind == .any ? "Approve everything for \(Self.long(m))" : "Allow for \(Self.long(m))"
        case .always:
            return cover?.kind == .any ? "Always approve everything…" : "Always allow…"
        }
    }

    /// What the approval covers, in a sentence under the button (plain text; the broker's words for the kind).
    public func explanation(_ duration: Duration, cover: GrantOption?) -> String {
        switch duration {
        case .once: return "Approves this request only. Nothing is remembered."
        case .minutes(let m):
            guard let cover else { return "" }
            return "Approves this request, and for \(Self.long(m)) also \(cover.label), without asking."
        case .always:
            guard let cover else { return "" }
            return "Approves this request, and from now on also \(cover.label), without asking, until you revoke it."
        }
    }

    /// The question to ask before sending those chips' decision (the broker's words), nil when there is none.
    public func question(_ duration: Duration, cover: GrantOption?) -> String? {
        duration == .once ? nil : cover?.confirm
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

/// Settings the iOS app shares with its notification extensions through their app group: where the broker is,
/// which registered device this is, and (for the expanded notification) the sign-in settings and the `device` label
/// decisions carry. No secrets: the tokens are in the app group's Keychain item (`sharedTokenStore`).
public struct SharedSettings {
    public let defaults: UserDefaults
    /// The app group's identifier, when known (it also names the shared Keychain access group).
    public let group: String?

    public init(defaults: UserDefaults, group: String? = nil) {
        self.defaults = defaults
        self.group = group
    }

    /// The app group named by the bundle's `ASBAppGroup` Info.plist key; nil when it is missing or unusable.
    public init?(bundle: Bundle) {
        guard let group = bundle.object(forInfoDictionaryKey: "ASBAppGroup") as? String, !group.isEmpty,
              !group.hasPrefix("$("), let d = UserDefaults(suiteName: group) else { return nil }
        defaults = d
        self.group = group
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

    /// The `device` label the app's decisions carry (`iphone:<name>` or `ipad:<name>`), so the extension's say the
    /// same.
    public var decisionDevice: String? {
        get { defaults.string(forKey: "decisionDevice") }
        nonmutating set { defaults.set(newValue, forKey: "decisionDevice") }
    }

    /// The signed-in broker's settings (no tokens), for the extension's own `OIDCClient` and `APIClient`.
    public var session: SharedSession? {
        get { defaults.data(forKey: "session").flatMap { try? JSONDecoder().decode(SharedSession.self, from: $0) } }
        nonmutating set { defaults.set(newValue.flatMap { try? JSONEncoder().encode($0) }, forKey: "session") }
    }
}

/// What the expanded notification needs to call the broker as the app does: its client URL and the identity
/// provider's settings. The tokens are separate (the shared Keychain item).
public struct SharedSession: Codable, Equatable, Sendable {
    public var brokerURL: URL
    public var config: ApproverConfig
    public var endpoints: OIDCEndpoints

    public init(brokerURL: URL, config: ApproverConfig, endpoints: OIDCEndpoints) {
        self.brokerURL = brokerURL
        self.config = config
        self.endpoints = endpoints
    }
}

#if canImport(Security)
extension SharedSettings {
    /// The app's token store: the app group's Keychain item, shared with its extensions, which takes over the
    /// session the app kept in its own group before (`MigratingTokenStore`). Without a group, the app's own.
    public func sharedTokenStore() -> any TokenStore {
        guard let group else { return KeychainTokenStore() }
        return MigratingTokenStore(shared: KeychainTokenStore.shared(group: group), legacy: KeychainTokenStore())
    }

    /// An extension's view of the same session: the app group's item only (it has no session of its own to move).
    public func extensionTokenStore() -> (any TokenStore)? {
        group.map { KeychainTokenStore.shared(group: $0) }
    }

    /// What coordinates refreshes of the shared session between the processes (nil without an app group
    /// container).
    public func refreshLock() -> (any RefreshLock)? {
        #if canImport(Darwin)
        return group.flatMap { FileRefreshLock.inAppGroup($0) }
        #else
        return nil
        #endif
    }
}
#endif
