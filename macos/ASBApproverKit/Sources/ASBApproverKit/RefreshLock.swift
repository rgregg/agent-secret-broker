import Foundation
#if canImport(Darwin)
import Darwin
#endif

/// Coordinates token refreshes across processes: the iOS app and its Notification Content Extension share one
/// session (the app group's Keychain item), and with refresh-token rotation a refresh token works once, so two
/// processes refreshing with the same one would end the session.
///
/// Nothing is ever locked across the network. `critical` runs a short, synchronous section (Keychain reads and
/// writes, the lease) under an exclusive lock; a process about to send a refresh takes the *lease* there (who, and
/// until when), sends with no lock held, then stores the result and drops the lease in another short section. The
/// other process, finding a live lease, waits for the result instead of sending its own. A process that dies or is
/// suspended mid-request holds no lock (iOS kills a suspended process that holds a file lock in a shared container,
/// 0xdead10cc); its lease simply runs out (`TokenState.leaseSeconds`, longer than a token request may take).
public protocol RefreshLock: Sendable {
    /// Runs `body` under the exclusive lock. `body` must not block or wait on the network.
    func critical<T>(_ body: () throws -> T) throws -> T
    /// The live lease's holder, or nil (none, or ended by `now`). Only inside `critical`.
    func leaseHolder(now: TimeInterval) -> String?
    /// Takes the lease until `until`, or drops it (`holder` nil). Only inside `critical`.
    func setLease(_ holder: String?, until: TimeInterval)
    /// A clock every process sharing the lock reads alike and that never goes back (seconds since boot).
    func now() -> TimeInterval
}

extension RefreshLock {
    public func now() -> TimeInterval { ProcessInfo.processInfo.systemUptime }

    /// Drops the lease only if `holder` still holds it: a process whose lease ran out while it was suspended must
    /// not drop the lease another process took over since. Only inside `critical`.
    public func releaseLease(_ holder: String) {
        if leaseHolder(now: now()) == holder {
            setLease(nil, until: 0)
        }
    }
}

/// In one process only (tests): an `NSLock` and the lease in memory.
public final class MemoryRefreshLock: RefreshLock, @unchecked Sendable {
    private let lock = NSRecursiveLock()
    private var holder: String?
    private var until: TimeInterval = 0
    private let clock: @Sendable () -> TimeInterval

    public init(clock: @escaping @Sendable () -> TimeInterval = { ProcessInfo.processInfo.systemUptime }) {
        self.clock = clock
    }

    public func critical<T>(_ body: () throws -> T) throws -> T {
        lock.lock()
        defer { lock.unlock() }
        return try body()
    }

    public func leaseHolder(now: TimeInterval) -> String? {
        lock.lock()
        defer { lock.unlock() }
        return holder != nil && now < until ? holder : nil
    }

    public func setLease(_ holder: String?, until: TimeInterval) {
        lock.lock()
        defer { lock.unlock() }
        self.holder = holder
        self.until = holder == nil ? 0 : until
    }

    public func now() -> TimeInterval { clock() }
}

#if canImport(Darwin)
/// An exclusive `flock` on a file in the app group's container, held only for `critical` (microseconds: a few
/// Keychain calls); the lease is a second file there (`<holder> <until>`, seconds since boot).
public final class FileRefreshLock: RefreshLock {
    public let url: URL
    public let leaseURL: URL
    /// How long `critical` waits for the other process's section. Those sections are a few Keychain calls and a
    /// small file write (well under a millisecond), so the wait blocks the calling thread (a cooperative one, from
    /// async code) only briefly, and never longer than this: a timeout means trouble, not contention.
    public let timeout: TimeInterval

    public init(url: URL, timeout: TimeInterval = 1) {
        self.url = url
        self.leaseURL = url.appendingPathExtension("lease")
        self.timeout = timeout
    }

    /// The lock file in the app group's container, or nil when there is no container (an unsigned build).
    public static func inAppGroup(_ group: String) -> FileRefreshLock? {
        guard let dir = FileManager.default.containerURL(forSecurityApplicationGroupIdentifier: group) else {
            return nil
        }
        return FileRefreshLock(url: dir.appendingPathComponent("token-refresh.lock"))
    }

    public func critical<T>(_ body: () throws -> T) throws -> T {
        let fd = open(url.path, O_RDWR | O_CREAT | O_CLOEXEC, 0o600)
        guard fd >= 0 else { throw URLError(.cannotOpenFile) }
        defer { close(fd) }
        let deadline = ProcessInfo.processInfo.systemUptime + timeout
        while flock(fd, LOCK_EX | LOCK_NB) != 0 {
            let err = errno
            guard err == EWOULDBLOCK || err == EINTR else { throw URLError(.cannotOpenFile) }
            guard ProcessInfo.processInfo.systemUptime < deadline else { throw URLError(.timedOut) }
            usleep(1_000)
        }
        defer { flock(fd, LOCK_UN) }
        return try body()
    }

    public func leaseHolder(now: TimeInterval) -> String? {
        guard let text = try? String(contentsOf: leaseURL, encoding: .utf8) else { return nil }
        let parts = text.split(separator: " ")
        guard parts.count == 2, let until = TimeInterval(parts[1]), now < until else { return nil }
        // A lease from before a reboot would read as live (the clock restarts at 0): never trust one longer than
        // any lease is ever taken for.
        guard until - now <= TokenState.leaseSeconds else { return nil }
        return String(parts[0])
    }

    public func setLease(_ holder: String?, until: TimeInterval) {
        if let holder {
            try? Data("\(holder) \(until)".utf8).write(to: leaseURL, options: .atomic)
        } else {
            try? FileManager.default.removeItem(at: leaseURL)
        }
    }
}
#endif
