import Foundation

/// What the address the user typed turned out to be.
public enum ConfigProbe: Equatable, Sendable {
    /// The client API itself: its approver configuration.
    case api(ApproverConfig)
    /// Not the client API: a redirect or a page that is not JSON, as the approval site behind a
    /// sign-in proxy answers. Worth asking that site where the client API is.
    case notAPI
}

public enum LinkError: Error, Equatable, Sendable {
    /// The link's `state` is not the one this sign-in sent (an old tab, another program, a web page).
    case stateMismatch
    /// The approval site's answer carried no usable client API URL.
    case invalid
}

/// Finding the client API from the address the user typed.
///
/// The app talks to the broker's client API (the URL agents use), but people know the approval
/// site's address (the web UI). So sign-in first tries the typed address as the client API
/// (`probe`). If it answers like the approval site instead, the app opens
/// `<site>/approver/link?state=<random>` in the browser. That page sits behind the same sign-in
/// proxy and identity check as every approval page, and sends the browser back to
/// `asb-approver://link?state=<same>&api_url=<url>` (from the broker's `approver_api.api_url`).
/// `apiURL` accepts that only with the state this sign-in generated, and the app then checks the
/// URL answers as the client API before it signs in there.
public enum BrokerLink {
    public static let path = "/approver/link"
    public static let scheme = "asb-approver"
    public static let host = "link"

    /// `GET <base>/v1/approver/config`, classified. Any JSON answer is the client API speaking (an
    /// error status throws the same error `fetchConfig` does); a redirect or a body that is not
    /// JSON is `.notAPI`. URLSession follows redirects, so a sign-in proxy usually shows up as its
    /// HTML login page.
    public static func probe(baseURL: URL, session: URLSession = .shared) async throws -> ConfigProbe {
        let req = APIClient.makeRequest(baseURL: baseURL, method: "GET", path: "/v1/approver/config")
        let (data, resp) = try await APIClient.send(req, session: session)
        if (300..<400).contains(resp.statusCode) {
            return .notAPI
        }
        guard (try? JSONSerialization.jsonObject(with: data, options: [.fragmentsAllowed])) != nil else {
            return .notAPI
        }
        guard (200..<300).contains(resp.statusCode) else { throw APIClient.failure(resp) }
        return .api(try APIClient.decode(ApproverConfig.self, from: data))
    }

    /// The approval site page to open in the browser.
    public static func linkURL(site: URL, state: String) -> URL {
        APIClient.makeRequest(baseURL: site, method: "GET", path: path,
                              query: [URLQueryItem(name: "state", value: state)]).url ?? site
    }

    /// `asb-approver://link?...`
    public static func isLink(_ url: URL) -> Bool {
        url.scheme?.lowercased() == scheme && url.host == host
    }

    /// The client API URL from the approval site's redirect, after checking `state`. The URL must
    /// be https, or http only to this computer, like a typed one.
    public static func apiURL(from callback: URL, expectedState: String) throws -> URL {
        guard isLink(callback),
              let items = URLComponents(url: callback, resolvingAgainstBaseURL: false)?.queryItems else {
            throw LinkError.invalid
        }
        // The state first: a link that is not the answer to our request must not be able to end or
        // steer the sign-in.
        let states = items.filter { $0.name == "state" }.compactMap(\.value)
        guard states.count == 1, states[0] == expectedState else { throw LinkError.stateMismatch }
        let urls = items.filter { $0.name == "api_url" }.compactMap(\.value)
        guard urls.count == 1, let url = URL(string: urls[0]), isUsableBrokerURL(url) else {
            throw LinkError.invalid
        }
        return url
    }

    /// https://, or http:// only to a loopback host (every call carries the approver's token).
    public static func isUsableBrokerURL(_ url: URL) -> Bool {
        guard let scheme = url.scheme?.lowercased(), let host = url.host, !host.isEmpty,
              url.user == nil, url.password == nil else { return false }
        if scheme == "https" {
            return true
        }
        let h = host.lowercased()
        return scheme == "http" && (h == "127.0.0.1" || h == "::1" || h == "[::1]" || h == "localhost")
    }
}
