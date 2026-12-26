import XCTest
@testable import ASBApproverKit

final class FirstConnectTests: XCTestCase {
    private var servers: [StubServer] = []

    override func tearDown() {
        servers.forEach { $0.close() }
        servers = []
        super.tearDown()
    }

    private let config: [String: Any] = ["issuer": "https://idp.example.test/o/asb/", "client_id": "cid",
                                         "scopes": ["openid"], "api_version": 1]

    /// A clock that only moves when a test moves it.
    private final class FakeClock: @unchecked Sendable {
        private let lock = NSLock()
        private var instant = ContinuousClock.now

        var now: ContinuousClock.Instant {
            lock.lock()
            defer { lock.unlock() }
            return instant
        }

        func advance(_ seconds: TimeInterval) {
            lock.lock()
            instant += .seconds(seconds)
            lock.unlock()
        }
    }

    private static let denied = URLError(.notConnectedToInternet, userInfo: [
        "_NSURLErrorNWPathKey": "unsatisfied (Local network prohibited), interface: en0",
    ])

    /// iOS fails the first connection to a LAN address while its Local Network prompt is up; the
    /// config fetch at sign-in goes through once the prompt is answered, without a second sign-in.
    func testTheConfigFetchWaitsOutTheLocalNetworkPrompt() async throws {
        let calls = Box(0)
        let data = try JSONSerialization.data(withJSONObject: config)
        let s = StubServer { _ in
            let n = calls.update { c -> Int in c += 1; return c }
            if n <= 3 {
                throw URLError(.notConnectedToInternet)
            }
            return .raw(200, data)
        }
        servers.append(s)
        let pauses = Box([TimeInterval]())
        let got = try await FirstConnect.retrying(sleep: { s in pauses.update { $0.append(s) } }) {
            try await APIClient.fetchConfig(baseURL: s.baseURL, session: s.session)
        }
        XCTAssertEqual(got.clientId, "cid")
        XCTAssertEqual(calls.get, 4)
        XCTAssertEqual(pauses.get, [FirstConnect.interval, FirstConnect.interval, FirstConnect.interval])
    }

    func testTheProbeIsRetriedToo() async throws {
        let calls = Box(0)
        let data = try JSONSerialization.data(withJSONObject: config)
        let s = StubServer { _ in
            let n = calls.update { c -> Int in c += 1; return c }
            if n == 1 {
                throw URLError(.networkConnectionLost)
            }
            return .raw(200, data)
        }
        servers.append(s)
        let got = try await FirstConnect.retrying(sleep: { _ in }) {
            try await BrokerLink.probe(baseURL: s.baseURL, session: s.session)
        }
        guard case .api(let cfg) = got else { return XCTFail("\(got)") }
        XCTAssertEqual(cfg.clientId, "cid")
        XCTAssertEqual(calls.get, 2)
    }

    func testGivesUpAfterTheLastAttempt() async {
        let calls = Box(0)
        do {
            _ = try await FirstConnect.retrying(attempts: 5, sleep: { _ in }) { () async throws -> Int in
                calls.update { $0 += 1 }
                throw Self.denied
            }
            XCTFail("no error")
        } catch {
            // the last error itself, path and all, so the advice can still be picked
            XCTAssertEqual((error as? URLError)?.code, .notConnectedToInternet)
            XCTAssertTrue(FirstConnect.isLocalNetworkDenied(error))
        }
        XCTAssertEqual(calls.get, 5)
    }

    /// Slow failures (a connection dropped after a while) stop at the time budget, not after 45 of them.
    func testGivesUpWhenTheTimeBudgetIsSpent() async {
        let clock = FakeClock()
        let calls = Box(0)
        do {
            _ = try await FirstConnect.retrying(budget: 45, now: { clock.now },
                                                sleep: { s in clock.advance(s) }) { () async throws -> Int in
                calls.update { $0 += 1 }
                clock.advance(20)
                throw URLError(.networkConnectionLost)
            }
            XCTFail("no error")
        } catch {
            XCTAssertEqual((error as? URLError)?.code, .networkConnectionLost)
        }
        // tries end at 20 s, 41 s and 62 s; no try starts after 45 s
        XCTAssertEqual(calls.get, 3)
    }

    func testOtherFailuresAreNotRetried() async {
        let failures: [Error] = [URLError(.cannotFindHost), URLError(.cannotConnectToHost), URLError(.timedOut),
                                 URLError(.serverCertificateUntrusted), URLError(.cancelled),
                                 APIError.http(status: 404), LinkError.invalid]
        for failure in failures {
            let calls = Box(0)
            do {
                _ = try await FirstConnect.retrying(sleep: { _ in }) { () async throws -> Int in
                    calls.update { $0 += 1 }
                    throw failure
                }
                XCTFail("no error")
            } catch {
                XCTAssertEqual(calls.get, 1, "\(failure)")
                // passed on unchanged
                let got = error as NSError, want = failure as NSError
                XCTAssertEqual(got.domain, want.domain, "\(failure)")
                XCTAssertEqual(got.code, want.code, "\(failure)")
                XCTAssertEqual(String(describing: error), String(describing: failure))
            }
        }
    }

    /// Cancel during the pause after a failed try: it stops there, with no further try.
    func testCancellationStopsTheWait() async {
        let calls = Box(0)
        let pausing = Gate()
        let task = Task { () async throws -> Int in
            try await FirstConnect.retrying(sleep: { _ in
                pausing.open()
                try await Task.sleep(for: .seconds(600))
            }) { () async throws -> Int in
                calls.update { $0 += 1 }
                throw URLError(.notConnectedToInternet)
            }
        }
        await pausing.wait()
        task.cancel()
        let result = await task.result
        XCTAssertThrowsError(try result.get()) { error in
            XCTAssertTrue(error is CancellationError, "\(error)")
        }
        XCTAssertEqual(calls.get, 1)
    }

    /// Already cancelled: not even a first try.
    func testACancelledTaskMakesNoTry() async {
        let calls = Box(0)
        let start = Gate()
        let task = Task { () async throws -> Int in
            await start.wait()
            return try await FirstConnect.retrying(sleep: { _ in }) { () async throws -> Int in
                calls.update { $0 += 1 }
                return 1
            }
        }
        task.cancel()
        start.open()
        let result = await task.result
        XCTAssertThrowsError(try result.get()) { error in
            XCTAssertTrue(error is CancellationError, "\(error)")
        }
        XCTAssertEqual(calls.get, 0)
    }

    /// A pause that is negative or not a number counts as none instead of trapping.
    func testABadIntervalIsNoPause() async throws {
        for interval in [-1, -.infinity, .infinity, .nan] as [TimeInterval] {
            let calls = Box(0)
            let pauses = Box([TimeInterval]())
            let got = try await FirstConnect.retrying(interval: interval,
                                                      sleep: { s in pauses.update { $0.append(s) } }) {
                () async throws -> Int in
                let n = calls.update { c -> Int in c += 1; return c }
                if n == 1 {
                    throw URLError(.notConnectedToInternet)
                }
                return n
            }
            XCTAssertEqual(got, 2, "\(interval)")
            XCTAssertEqual(pauses.get, [0], "\(interval)")
        }
        // and the real sleep takes a zero pause
        let calls = Box(0)
        let n = try await FirstConnect.retrying(interval: -5) { () async throws -> Int in
            if calls.update({ c -> Int in c += 1; return c }) == 1 {
                throw URLError(.notConnectedToInternet)
            }
            return 7
        }
        XCTAssertEqual(n, 7)
        XCTAssertEqual(calls.get, 2)
    }

    private struct PathDescription: CustomStringConvertible {
        var description: String { "unsatisfied (Local network prohibited), interface: en0" }
    }

    func testLocalNetworkDenialIsRecognisedFromThePath() {
        XCTAssertTrue(FirstConnect.isLocalNetworkDenied(Self.denied))
        // the path as an object, not a string
        XCTAssertTrue(FirstConnect.isLocalNetworkDenied(
            URLError(.notConnectedToInternet, userInfo: ["_NSURLErrorNWPathKey": PathDescription()])))
        // only in the underlying error
        let underlying = NSError(domain: "kCFErrorDomainCFNetwork", code: -1009,
                                 userInfo: ["_NSURLErrorNWPathKey": "unsatisfied (Local network prohibited)"])
        XCTAssertTrue(FirstConnect.isLocalNetworkDenied(
            URLError(.notConnectedToInternet, userInfo: [NSUnderlyingErrorKey: underlying])))
        XCTAssertFalse(FirstConnect.isLocalNetworkDenied(URLError(.notConnectedToInternet)))
        XCTAssertFalse(FirstConnect.isLocalNetworkDenied(
            URLError(.notConnectedToInternet, userInfo: ["_NSURLErrorNWPathKey": "unsatisfied (No network route)"])))
        // the right words on another error are not it
        XCTAssertFalse(FirstConnect.isLocalNetworkDenied(
            URLError(.cannotFindHost, userInfo: ["_NSURLErrorNWPathKey": "unsatisfied (Local network prohibited)"])))
        XCTAssertFalse(FirstConnect.isLocalNetworkDenied(
            NSError(domain: "other", code: -1009, userInfo: [NSLocalizedDescriptionKey: "Local network prohibited"])))
        XCTAssertFalse(FirstConnect.isLocalNetworkDenied(LinkError.invalid))
    }

    func testTheAdviceSaysWhereToAllowItAndToTryAgain() throws {
        let advice = try XCTUnwrap(FirstConnect.localNetworkAdvice(for: Self.denied))
        XCTAssertTrue(advice.contains("Privacy & Security > Local Network"), advice)
        // shown after sign-in too (deciding, history), so not "sign in again"
        XCTAssertTrue(advice.hasSuffix("then try again."), advice)
        XCTAssertFalse(advice.contains("sign in"), advice)
        #if os(macOS)
        XCTAssertTrue(advice.contains("System Settings"), advice)
        #else
        XCTAssertFalse(advice.contains("System Settings"), advice)
        #endif
        XCTAssertNil(FirstConnect.localNetworkAdvice(for: URLError(.notConnectedToInternet)))
        XCTAssertNil(FirstConnect.localNetworkAdvice(for: URLError(.cannotConnectToHost)))
    }
}
