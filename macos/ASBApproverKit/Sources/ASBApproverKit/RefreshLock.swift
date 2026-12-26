import Foundation
#if canImport(Darwin)
import Darwin
#endif

/// Serializes token refreshes across processes: the iOS app and its Notification Content Extension share one
/// session (the app group's Keychain item), and with refresh-token rotation a refresh token works once, so two
/// processes refreshing with the same one would end the session. Whoever holds the lock reads the stored tokens
/// first and uses the other process's fresh ones when it already refreshed (`OIDCClient`, `TokenState`).
public protocol RefreshLock: Sendable {
    /// Runs `body` while holding the lock.
    func withLock<T: Sendable>(_ body: @Sendable () async throws -> T) async throws -> T
}

#if canImport(Darwin)
/// An exclusive `flock` on a file (in the app group's container). The kernel releases it if the process dies.
/// It is held only for one token request (at most `OIDCClient`'s token timeout), so a suspended app never keeps it
/// for long.
public final class FileRefreshLock: RefreshLock {
    public let url: URL
    /// How long to wait for the other process before giving up (a transient error: the caller retries later).
    public let timeout: TimeInterval

    public init(url: URL, timeout: TimeInterval = 20) {
        self.url = url
        self.timeout = timeout
    }

    /// The lock file in the app group's container, or nil when there is no container (an unsigned build).
    public static func inAppGroup(_ group: String) -> FileRefreshLock? {
        guard let dir = FileManager.default.containerURL(forSecurityApplicationGroupIdentifier: group) else {
            return nil
        }
        return FileRefreshLock(url: dir.appendingPathComponent("token-refresh.lock"))
    }

    public func withLock<T: Sendable>(_ body: @Sendable () async throws -> T) async throws -> T {
        let fd = open(url.path, O_RDWR | O_CREAT | O_CLOEXEC, 0o600)
        guard fd >= 0 else { return try await body() }       // no lock file to be had: as before sharing
        defer { close(fd) }
        let deadline = Date().addingTimeInterval(timeout)
        while flock(fd, LOCK_EX | LOCK_NB) != 0 {
            guard Date() < deadline else { throw URLError(.timedOut) }
            try await Task.sleep(nanoseconds: 50_000_000)
        }
        defer { flock(fd, LOCK_UN) }
        return try await body()
    }
}
#endif
