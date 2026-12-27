import Foundation
#if canImport(Security)
import Security
#endif

/// The OIDC tokens the app holds.
public struct Tokens: Codable, Equatable, Sendable {
    public var accessToken: String
    public var refreshToken: String?
    /// When the access token expires (from `expires_in`), if the provider said.
    public var expiresAt: Date?
    public var idToken: String?
    /// A random id per sign-in, kept through refreshes: a process that shares the stored session (the iOS app and
    /// its expanded notification) never adopts tokens of another sign-in (`TokenState.sharedRefresh`). Nil for a
    /// session stored before it existed.
    public var sessionID: String?

    public init(accessToken: String, refreshToken: String? = nil, expiresAt: Date? = nil, idToken: String? = nil,
                sessionID: String? = nil) {
        self.accessToken = accessToken
        self.refreshToken = refreshToken
        self.expiresAt = expiresAt
        self.idToken = idToken
        self.sessionID = sessionID
    }
}

/// Where the tokens persist between launches.
public protocol TokenStore: Sendable {
    func load() -> Tokens?
    func save(_ tokens: Tokens)
    func clear()
}

/// In memory only (tests, previews).
public final class MemoryTokenStore: TokenStore, @unchecked Sendable {
    private let lock = NSLock()
    private var tokens: Tokens?

    public init(_ tokens: Tokens? = nil) {
        self.tokens = tokens
    }

    public func load() -> Tokens? {
        lock.lock()
        defer { lock.unlock() }
        return tokens
    }

    public func save(_ tokens: Tokens) {
        lock.lock()
        defer { lock.unlock() }
        self.tokens = tokens
    }

    public func clear() {
        lock.lock()
        defer { lock.unlock() }
        tokens = nil
    }
}

#if canImport(Security)
/// The four Keychain calls `KeychainTokenStore` makes, so tests can stand in a model of the iOS Keychain's
/// matching rules (`SystemKeychain` is the real one).
public protocol KeychainBackend: Sendable {
    func copyData(_ query: [String: Any]) -> Data?
    func update(_ query: [String: Any], _ attributes: [String: Any]) -> OSStatus
    func add(_ attributes: [String: Any]) -> OSStatus
    func delete(_ query: [String: Any]) -> OSStatus
}

public struct SystemKeychain: KeychainBackend {
    public init() {}

    public func copyData(_ query: [String: Any]) -> Data? {
        var q = query
        q[kSecReturnData as String] = true
        q[kSecMatchLimit as String] = kSecMatchLimitOne
        var out: CFTypeRef?
        guard SecItemCopyMatching(q as CFDictionary, &out) == errSecSuccess else { return nil }
        return out as? Data
    }

    public func update(_ query: [String: Any], _ attributes: [String: Any]) -> OSStatus {
        SecItemUpdate(query as CFDictionary, attributes as CFDictionary)
    }

    public func add(_ attributes: [String: Any]) -> OSStatus {
        SecItemAdd(attributes as CFDictionary, nil)
    }

    public func delete(_ query: [String: Any]) -> OSStatus {
        SecItemDelete(query as CFDictionary)
    }
}

/// One generic-password Keychain item (service `asb-approver`), readable only after the first
/// unlock and never migrated to another device. The item holds the JSON-encoded `Tokens`.
///
/// `accessGroup` (the iOS app group) puts the item where the app's extensions can read it too; nil is the
/// app's own default group (the Mac app, and the iOS app before it shared its session). A query without an access
/// group matches the item in every group the app may use (a delete too), so the shared item has an account of its
/// own (`sharedAccount`): the app's old item (`tokens`) can be read and deleted without touching it.
public final class KeychainTokenStore: TokenStore {
    public let service: String
    public let account: String
    public let accessGroup: String?
    private let backend: any KeychainBackend

    /// The account of the shared (app group) item.
    public static let sharedAccount = "shared-tokens"

    public init(service: String = "asb-approver", account: String = "tokens", accessGroup: String? = nil,
                backend: any KeychainBackend = SystemKeychain()) {
        self.service = service
        self.account = account
        self.accessGroup = accessGroup
        self.backend = backend
    }

    /// The app group's item, shared by the iOS app and its extensions.
    public static func shared(group: String, backend: any KeychainBackend = SystemKeychain()) -> KeychainTokenStore {
        KeychainTokenStore(account: sharedAccount, accessGroup: group, backend: backend)
    }

    var query: [String: Any] {
        var q: [String: Any] = [kSecClass as String: kSecClassGenericPassword,
                                kSecAttrService as String: service,
                                kSecAttrAccount as String: account]
        if let accessGroup {
            q[kSecAttrAccessGroup as String] = accessGroup
        }
        return q
    }

    public func load() -> Tokens? {
        guard let data = backend.copyData(query) else { return nil }
        return try? JSONDecoder().decode(Tokens.self, from: data)
    }

    public func save(_ tokens: Tokens) {
        _ = write(tokens)
    }

    /// Saves and says whether the Keychain took it (an unsigned build has no app group to write to).
    @discardableResult
    public func write(_ tokens: Tokens) -> Bool {
        guard let data = try? JSONEncoder().encode(tokens) else { return false }
        let attrs: [String: Any] = [
            kSecValueData as String: data,
            kSecAttrAccessible as String: kSecAttrAccessibleAfterFirstUnlockThisDeviceOnly,
        ]
        var status = backend.update(query, attrs)
        if status == errSecItemNotFound {
            var add = query
            for (k, v) in attrs { add[k] = v }
            status = backend.add(add)
        }
        return status == errSecSuccess
    }

    public func clear() {
        _ = backend.delete(query)
    }
}
#endif

/// A store that says whether a save went through.
public protocol WritableTokenStore: TokenStore {
    @discardableResult func write(_ tokens: Tokens) -> Bool
}

/// The iOS app's session, shared with its notification extensions: `shared` (the app group's Keychain item) is
/// the store, and a session the app kept in `legacy` (its own group, before it shared it) moves there on first
/// use. When `shared` cannot be written (a build without the app group), everything stays in `legacy`.
public final class MigratingTokenStore: TokenStore, @unchecked Sendable {
    private let shared: any WritableTokenStore
    private let legacy: any TokenStore
    private let lock = NSLock()

    public init(shared: any WritableTokenStore, legacy: any TokenStore) {
        self.shared = shared
        self.legacy = legacy
    }

    public func load() -> Tokens? {
        lock.lock()
        defer { lock.unlock() }
        if let t = shared.load() {
            return t
        }
        guard let old = legacy.load() else { return nil }
        if shared.write(old) {
            legacy.clear()
        }
        return old
    }

    public func save(_ tokens: Tokens) {
        lock.lock()
        defer { lock.unlock() }
        if shared.write(tokens) {
            legacy.clear()
        } else {
            legacy.save(tokens)
        }
    }

    public func clear() {
        lock.lock()
        defer { lock.unlock() }
        shared.clear()
        legacy.clear()
    }
}

#if canImport(Security)
extension KeychainTokenStore: WritableTokenStore {}
#endif
