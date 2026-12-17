import XCTest
@testable import ASBApproverKit

final class BrokerLinkTests: XCTestCase {
    private var servers: [StubServer] = []

    override func tearDown() {
        servers.forEach { $0.close() }
        servers = []
        super.tearDown()
    }

    private func server(_ handler: @escaping StubHandler) -> StubServer {
        let s = StubServer(handler)
        servers.append(s)
        return s
    }

    private let config: [String: Any] = ["issuer": "https://idp.example.test/o/asb/", "client_id": "cid",
                                         "scopes": ["openid"], "api_version": 1]

    func testTheClientAPIAnswersItsConfig() async throws {
        let data = try JSONSerialization.data(withJSONObject: config)
        let s = server { _ in .raw(200, data) }
        let got = try await BrokerLink.probe(baseURL: s.baseURL, session: s.session)
        guard case .api(let cfg) = got else { return XCTFail("\(got)") }
        XCTAssertEqual(cfg.clientId, "cid")
        let rec = try XCTUnwrap(s.recorded.first)
        XCTAssertEqual(rec.path, "/v1/approver/config")
        XCTAssertNil(rec.authorization)
    }

    func testASignInProxyOrWebPageIsNotTheAPI() async throws {
        let html = Data("<!doctype html><title>Sign in</title>".utf8)
        // A sign-in proxy: whether or not URLSession follows the redirect, the answer is not the API.
        let proxy = server { rec in
            rec.path == "/login" ? .raw(200, html, headers: ["Content-Type": "text/html"])
                : StubResponse(status: 302, headers: ["Location": "/login"])
        }
        let proxied = try await BrokerLink.probe(baseURL: proxy.baseURL, session: proxy.session)
        XCTAssertEqual(proxied, .notAPI)
        let answers: [StubResponse] = [
            .raw(200, html, headers: ["Content-Type": "text/html"]),
            .raw(403, html, headers: ["Content-Type": "text/html"]),
            .raw(404, Data()),
            // bare JSON values that are not objects: a proxy's plain-text status, say
            .raw(403, Data("403".utf8)),
            .raw(404, Data("null".utf8)),
            .raw(200, Data("true".utf8)),
        ]
        for answer in answers {
            let s = server { _ in answer }
            let got = try await BrokerLink.probe(baseURL: s.baseURL, session: s.session)
            XCTAssertEqual(got, .notAPI, "\(answer.status)")
        }
    }

    func testRedirectsAreNeverFollowed() async throws {
        // The redirect target answers a perfectly good config: following it would take it for the API.
        let body = try JSONSerialization.data(withJSONObject: config)
        let s = server { rec in
            rec.path == "/elsewhere/v1/approver/config" ? .raw(200, body)
                : StubResponse(status: 302, headers: ["Location": "/elsewhere/v1/approver/config"])
        }
        let got = try await BrokerLink.probe(baseURL: s.baseURL, session: s.session)
        XCTAssertEqual(got, .notAPI)
        XCTAssertEqual(s.recorded(path: "/elsewhere/v1/approver/config").count, 0)
        // fetchConfig (the looked-up URL, and every API call) does not follow one either.
        do {
            _ = try await APIClient.fetchConfig(baseURL: s.baseURL, session: s.session)
            XCTFail("a redirect was taken for the config")
        } catch {
            XCTAssertEqual(error as? APIError, .invalidResponse)
        }
        XCTAssertEqual(s.recorded(path: "/elsewhere/v1/approver/config").count, 0)
    }

    func testTheNoRedirectDelegateRefusesEveryRedirect() {
        let s = server { _ in .raw(200, Data()) }
        let task = s.session.dataTask(with: s.url("/a"))
        let resp = HTTPURLResponse(url: s.url("/a"), statusCode: 302, httpVersion: "HTTP/1.1",
                                   headerFields: ["Location": "https://elsewhere.test/"])!
        let refused = Box(false)
        NoRedirects.shared.urlSession(s.session, task: task, willPerformHTTPRedirection: resp,
                                      newRequest: URLRequest(url: URL(string: "https://elsewhere.test/")!)) { next in
            refused.update { $0 = (next == nil) }
        }
        XCTAssertTrue(refused.get)
    }

    func testJSONErrorsAreTheAPISpeaking() async {
        let cases: [(StubResponse, APIError)] = [
            (.json(404, ["error": "not found"]), .http(status: 404)),
            (.json(401, ["error": "unauthorized"]), .http(status: 401)),
            (.json(200, ["unexpected": true]), .invalidResponse),
        ]
        for (answer, want) in cases {
            let s = server { _ in answer }
            do {
                _ = try await BrokerLink.probe(baseURL: s.baseURL, session: s.session)
                XCTFail("no error for \(answer.status)")
            } catch {
                XCTAssertEqual(error as? APIError, want)
            }
        }
    }

    func testTheWebPageIsTheReportedSiteThenTheTypedOne() {
        let typed = URL(string: "https://typed.example")!
        XCTAssertEqual(BrokerLink.webURL(reported: "https://broker.example", typedSite: typed)?.absoluteString,
                       "https://broker.example")
        XCTAssertEqual(BrokerLink.webURL(reported: nil, typedSite: typed), typed)
        XCTAssertEqual(BrokerLink.webURL(reported: "https://broker.example/asb", typedSite: nil)?.absoluteString,
                       "https://broker.example/asb")
        XCTAssertEqual(BrokerLink.webURL(reported: "http://127.0.0.1:8080", typedSite: nil)?.absoluteString,
                       "http://127.0.0.1:8080")
        XCTAssertNil(BrokerLink.webURL(reported: nil, typedSite: nil))
        // A reported address that isn't plain is skipped, not opened.
        for bad in ["javascript:alert(1)", "http://broker.example", "https://u@broker.example",
                    "https://broker.example/?x", "https://broker.example/#x", "broker.example", ""] {
            XCTAssertNil(BrokerLink.webURL(reported: bad, typedSite: nil), bad)
            XCTAssertEqual(BrokerLink.webURL(reported: bad, typedSite: typed), typed, bad)
        }
    }

    func testLinkURLCarriesTheState() {
        XCTAssertEqual(BrokerLink.linkURL(site: URL(string: "https://broker.example.test/")!, state: "abc_-1")
                           .absoluteString,
                       "https://broker.example.test/approver/link?state=abc_-1")
    }

    func testTheLinkGivesTheAPIURLOnlyForOurState() throws {
        let ok = URL(string: "asb-approver://link?state=s1&api_url=https%3A%2F%2Fsecrets-api.example.test")!
        XCTAssertTrue(BrokerLink.isLink(ok))
        XCTAssertFalse(BrokerLink.isLink(URL(string: "asb-approver://callback?code=x&state=s1")!))
        XCTAssertEqual(try BrokerLink.apiURL(from: ok, expectedState: "s1").absoluteString,
                       "https://secrets-api.example.test")
        XCTAssertThrowsError(try BrokerLink.apiURL(from: ok, expectedState: "s2")) {
            XCTAssertEqual($0 as? LinkError, .stateMismatch)
        }
        let twice = URL(string: "asb-approver://link?state=s1&state=s1&api_url=https%3A%2F%2Fa.example.test")!
        XCTAssertThrowsError(try BrokerLink.apiURL(from: twice, expectedState: "s1")) {
            XCTAssertEqual($0 as? LinkError, .stateMismatch)
        }
        let valueless = URL(string: "asb-approver://link?state&state=s1&api_url=https%3A%2F%2Fa.example.test")!
        XCTAssertThrowsError(try BrokerLink.apiURL(from: valueless, expectedState: "s1")) {
            XCTAssertEqual($0 as? LinkError, .stateMismatch)
        }
        let local = URL(string: "asb-approver://link?state=s1&api_url=http%3A%2F%2F127.0.0.1%3A8800")!
        XCTAssertEqual(try BrokerLink.apiURL(from: local, expectedState: "s1").absoluteString,
                       "http://127.0.0.1:8800")
    }

    func testTheLinkRefusesUnusableAPIURLs() {
        for bad in ["asb-approver://link?state=s1",
                    "asb-approver://link?state=s1&api_url=",
                    "asb-approver://link?state=s1&api_url=secrets-api.example.test",
                    "asb-approver://link?state=s1&api_url=http%3A%2F%2Fsecrets-api.example.test",
                    "asb-approver://link?state=s1&api_url=javascript%3Aalert(1)",
                    "asb-approver://link?state=s1&api_url=https%3A%2F%2Fa.example.test&api_url=https%3A%2F%2Fb.example.test",
                    "asb-approver://callback?state=s1&api_url=https%3A%2F%2Fa.example.test",
                    // a valueless duplicate still counts
                    "asb-approver://link?state=s1&api_url&api_url=https%3A%2F%2Fa.example.test",
                    // user info, even empty, and what it can hide
                    "asb-approver://link?state=s1&api_url=https%3A%2F%2Fbroker.example.test%40evil.example.test",
                    "asb-approver://link?state=s1&api_url=https%3A%2F%2F%40evil.example.test",
                    "asb-approver://link?state=s1&api_url=http%3A%2F%2Fuser%3Apass%40127.0.0.1%3A8800",
                    // a query or fragment, even empty
                    "asb-approver://link?state=s1&api_url=https%3A%2F%2Fa.example.test%2F%3Fx%3D1",
                    "asb-approver://link?state=s1&api_url=https%3A%2F%2Fa.example.test%3F",
                    "asb-approver://link?state=s1&api_url=https%3A%2F%2Fa.example.test%23top",
                    "asb-approver://link?state=s1&api_url=https%3A%2F%2Fa.example.test%23",
                    // a backslash, whitespace, non-ASCII, a scheme that is not spelled exactly
                    "asb-approver://link?state=s1&api_url=https%3A%2F%2Fa.example.test%5Cb",
                    "asb-approver://link?state=s1&api_url=%20https%3A%2F%2Fa.example.test",
                    "asb-approver://link?state=s1&api_url=https%3A%2F%2Fa.example.test%20",
                    "asb-approver://link?state=s1&api_url=https%3A%2F%2Fa.example.test%2F%E2%80%AE",
                    "asb-approver://link?state=s1&api_url=HTTPS%3A%2F%2Fa.example.test"] {
            XCTAssertThrowsError(try BrokerLink.apiURL(from: URL(string: bad)!, expectedState: "s1"), bad) {
                XCTAssertEqual($0 as? LinkError, .invalid, bad)
            }
        }
    }
}
