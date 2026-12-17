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

    /// `GET <base>/v1/approver/config`, classified. A JSON object is the client API speaking (an
    /// error status throws the same error `fetchConfig` does); a redirect, or a body that is not a
    /// JSON object, is `.notAPI`. Redirects are never followed (`APIClient.send`), as on Linux: a
    /// sign-in proxy shows up as its 302, and nothing at the redirect target is ever asked.
    public static func probe(baseURL: URL, session: URLSession = .shared) async throws -> ConfigProbe {
        let req = APIClient.makeRequest(baseURL: baseURL, method: "GET", path: "/v1/approver/config")
        let (data, resp) = try await APIClient.send(req, session: session)
        if (300..<400).contains(resp.statusCode) {
            return .notAPI
        }
        // The client listener answers JSON objects only; a bare `403` or `null` from something in
        // between is not it.
        guard (try? JSONSerialization.jsonObject(with: data)) is [String: Any] else {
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

    /// The client API URL from the approval site's redirect, after checking `state`. The URL must be
    /// exactly a client API address (`isExactAPIURL`), the same rule as the broker's
    /// `approver_api.api_url` check and the Linux app's.
    public static func apiURL(from callback: URL, expectedState: String) throws -> URL {
        guard isLink(callback),
              let items = URLComponents(url: callback, resolvingAgainstBaseURL: false)?.queryItems else {
            throw LinkError.invalid
        }
        // The state first: a link that is not the answer to our request must not be able to end or
        // steer the sign-in.
        // Each name is counted before its value is read, so a valueless duplicate (`?state&state=x`)
        // still counts as a second one.
        let states = items.filter { $0.name == "state" }
        guard states.count == 1, states[0].value == expectedState else { throw LinkError.stateMismatch }
        let urls = items.filter { $0.name == "api_url" }
        guard urls.count == 1, let raw = urls[0].value, isExactAPIURL(raw), let url = URL(string: raw),
              isUsableBrokerURL(url) else {
            throw LinkError.invalid
        }
        return url
    }

    /// The broker's web page, for "Open broker": the approval site's address the broker reports
    /// (`web_url` in its config), else the address typed at sign-in when it turned out to be the
    /// approval site. The client API URL the app signs in at is not it. Each must be an exact
    /// `https://` address (or `http://` to this Mac), as an `api_url` must; anything else is unknown.
    public static func webURL(reported: String?, typedSite: URL?) -> URL? {
        if let raw = reported, isExactAPIURL(raw), let url = URL(string: raw), isUsableBrokerURL(url) {
            return url
        }
        if let site = typedSite, isExactAPIURL(site.absoluteString), isUsableBrokerURL(site) {
            return site
        }
        return nil
    }

    /// An explicit `https://` or `http://`, printable ASCII only, and no `@`, `?`, `#` or backslash:
    /// no user info, query or fragment, not even empty ones. Nothing is trimmed or completed, unlike
    /// a typed address.
    public static func isExactAPIURL(_ raw: String) -> Bool {
        let banned: Set<UInt8> = [0x40, 0x3F, 0x23, 0x5C]     // @ ? # backslash
        guard raw.hasPrefix("https://") || raw.hasPrefix("http://") else { return false }
        return raw.utf8.allSatisfy { b in b >= 0x21 && b <= 0x7E && !banned.contains(b) }
    }

    /// https://, or http:// only to a loopback host (every call carries the approver's token).
    public static func isUsableBrokerURL(_ url: URL) -> Bool {
        guard let scheme = url.scheme?.lowercased(), let host = url.host, !host.isEmpty,
              url.user == nil, url.password == nil, url.query == nil, url.fragment == nil else { return false }
        if scheme == "https" {
            return true
        }
        let h = host.lowercased()
        return scheme == "http" && (h == "127.0.0.1" || h == "::1" || h == "[::1]" || h == "localhost")
    }
}
