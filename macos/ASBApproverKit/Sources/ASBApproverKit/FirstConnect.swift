import Foundation

/// The first connections at sign-in, retried while the system holds them back.
///
/// The client API is usually on the home LAN (the broker's `approver_api.api_url`, for example a
/// `10.0.0.x` address, reached off the LAN through a Tailscale subnet route). The first time an app
/// connects to an address on its local network, iOS (and macOS 15) shows the Local Network prompt and
/// fails that connection at once, without waiting for the answer: `URLError.notConnectedToInternet`
/// with the path "unsatisfied (Local network prohibited)". At sign-in that first connection is the
/// config fetch right after the approval site's link page, so a fresh install's first sign-in always
/// failed and the second (permission granted by then) worked. Retrying for a while lets the user
/// answer the prompt; the next try after "Allow" goes through.
public enum FirstConnect {
    /// At most this many tries, one `interval` apart...
    public static let attempts = 45
    public static let interval: TimeInterval = 1
    /// ...and no new try once this much time has passed since the first: about 45 s to read and
    /// answer the prompt. A try already running is not cut short, so a request that hangs until its
    /// own timeout (30 s) can stretch the whole wait to about 75 s, never minutes.
    public static let budget: TimeInterval = 45

    /// Errors that mean the system has not let the connection out yet (Local Network prompt
    /// unanswered, the VPN or Wi-Fi still coming up, the app just back from the sign-in sheet).
    /// Not a wrong host, a refused connection, a timeout or a TLS failure: those are not what the
    /// prompt causes, and retrying them would only delay the error.
    public static func isWorthRetrying(_ error: Error) -> Bool {
        guard let e = error as? URLError else { return false }
        switch e.code {
        case .notConnectedToInternet, .networkConnectionLost:
            return true
        default:
            return false
        }
    }

    /// Whether the system refused the connection for Local Network privacy (the user chose "Don't
    /// Allow", or has not answered yet). Read from the failure's network path description, which has
    /// no public API; only used to pick the advice shown.
    public static func isLocalNetworkDenied(_ error: Error) -> Bool {
        guard let e = error as? URLError, e.code == .notConnectedToInternet else { return false }
        return (e as NSError).userInfo.values.contains { value in
            String(describing: value).lowercased().contains("local network prohibited")
        }
    }

    /// What to tell the user when `error` is a Local Network refusal (else nil): where to turn the
    /// app's access back on. Shared by sign-in and every later call, so it says "try again".
    public static func localNetworkAdvice(for error: Error) -> String? {
        guard isLocalNetworkDenied(error) else { return nil }
        #if os(macOS)
        return "macOS is not letting the app reach the broker on your local network. Turn on ASB Approver "
            + "in System Settings > Privacy & Security > Local Network, then try again."
        #else
        return "Your iPhone or iPad is not letting the app reach the broker on your local network. Turn on "
            + "Settings > Privacy & Security > Local Network > ASB Approver, then try again."
        #endif
    }

    /// Runs `attempt`, trying again after `interval` while it fails with `isWorthRetrying`, up to
    /// `attempts` tries and `budget` seconds in all; the last error is thrown. Cancellation stops it
    /// before the next try and during the pause (`CancellationError`). A negative or non-finite
    /// `interval` counts as no pause. `now` and `sleep` are for tests.
    public static func retrying<T>(attempts: Int = attempts, interval: TimeInterval = interval,
                                   budget: TimeInterval = budget,
                                   now: () -> ContinuousClock.Instant = { ContinuousClock.now },
                                   sleep: (@Sendable (TimeInterval) async throws -> Void)? = nil,
                                   _ attempt: () async throws -> T) async throws -> T {
        let pause = interval.isFinite ? max(0, interval) : 0
        let limit = budget.isFinite ? max(0, budget) : 0
        let deadline = now() + .seconds(limit)
        var tried = 0
        while true {
            try Task.checkCancellation()
            tried += 1
            do {
                return try await attempt()
            } catch let error where tried < attempts && isWorthRetrying(error)
                        && now() + .seconds(pause) < deadline {
                // Not a default closure argument: calling an async default argument closure crashes the
                // task allocator ("freed pointer was not the last allocation").
                if let sleep {
                    try await sleep(pause)
                } else {
                    try await Task.sleep(for: .seconds(pause))
                }
            }
        }
    }
}
