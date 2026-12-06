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
        ]
        for answer in answers {
            let s = server { _ in answer }
            let got = try await BrokerLink.probe(baseURL: s.baseURL, session: s.session)
            XCTAssertEqual(got, .notAPI, "\(answer.status)")
        }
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
                    "asb-approver://callback?state=s1&api_url=https%3A%2F%2Fa.example.test"] {
            XCTAssertThrowsError(try BrokerLink.apiURL(from: URL(string: bad)!, expectedState: "s1"), bad) {
                XCTAssertEqual($0 as? LinkError, .invalid, bad)
            }
        }
    }
}
