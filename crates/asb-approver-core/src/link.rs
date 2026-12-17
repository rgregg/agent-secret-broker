//! Finding the client API from the address the user typed.
//!
//! The app talks to the broker's client API (the URL agents use), but people know the approval site's address
//! (the web UI). So sign-in first tries the typed address as the client API (`probe`). If it answers like the
//! approval site instead (a redirect to a sign-in proxy, or an HTML page), the app opens
//! `<site>/approver/link?state=<random>` in the browser. That page sits behind the same sign-in proxy and identity
//! check as every approval page, and sends the browser back to `asb-approver://link?state=<same>&api_url=<url>`
//! (from the broker's `approver_api.api_url`). `api_url` accepts that only with the state this sign-in generated,
//! and the app then checks the URL answers as the client API before it signs in there.

use crate::api::ApiClient;
use crate::error::Error;
use crate::http::{Request, Transport};
use crate::models::ApproverConfig;
use crate::oidc::CALLBACK_SCHEME;

/// The page on the approval site that hands the client API URL back to the app.
pub const LINK_PATH: &str = "/approver/link";
/// The host part of the app URL that page redirects to: `asb-approver://link?...`.
pub const LINK_HOST: &str = "link";

/// What the typed address turned out to be.
#[derive(Debug, Clone, PartialEq)]
pub enum Probe {
    /// The client API itself: its approver configuration.
    Api(ApproverConfig),
    /// Not the client API: a redirect or a page that is not JSON, as the approval site behind a sign-in proxy
    /// answers. Worth asking that site where the client API is.
    NotApi,
}

/// `GET <base>/v1/approver/config`, classified. Any JSON answer is the client API speaking (an error status
/// becomes the same error `fetch_config` gives); a redirect or a body that is not JSON is `NotApi`.
pub fn probe(base_url: &str, transport: &dyn Transport) -> Result<Probe, Error> {
    let url = crate::api::endpoint(base_url, "/v1/approver/config", &[]);
    let resp = transport
        .send(&Request::new("GET", url))
        .map_err(|_| Error::Network)?;
    if (300..400).contains(&resp.status) {
        return Ok(Probe::NotApi);
    }
    // The client listener answers JSON objects only; a bare `403` or `null` from something in between is not it.
    if !matches!(
        serde_json::from_slice::<serde_json::Value>(&resp.body),
        Ok(serde_json::Value::Object(_))
    ) {
        return Ok(Probe::NotApi);
    }
    ApiClient::config_from(&resp).map(Probe::Api)
}

/// The approval site page to open in the browser.
pub fn link_url(site: &str, state: &str) -> String {
    crate::api::endpoint(site, LINK_PATH, &[("state", state.to_string())])
}

/// `asb-approver://link?...`
pub fn is_link(uri: &str) -> bool {
    url::Url::parse(uri)
        .map(|u| u.scheme() == CALLBACK_SCHEME && u.host_str() == Some(LINK_HOST))
        .unwrap_or(false)
}

/// The client API URL from the approval site's redirect, after checking `state`. The URL must be exactly a client
/// API address, the same rule as the broker's `approver_api.api_url` check and the Mac app's: an explicit
/// `https://` (or `http://` to this computer), printable ASCII only, and no `@`, `?`, `#` or backslash, so no user
/// info, query or fragment, not even empty ones. Nothing is trimmed or completed, unlike a typed address.
pub fn api_url(uri: &str, expected_state: &str) -> Result<String, Error> {
    let u = url::Url::parse(uri).map_err(|_| Error::LinkInvalid)?;
    if u.scheme() != CALLBACK_SCHEME || u.host_str() != Some(LINK_HOST) {
        return Err(Error::LinkInvalid);
    }
    let values = |name: &str| -> Vec<String> {
        u.query_pairs()
            .filter(|(k, _)| k == name)
            .map(|(_, v)| v.into_owned())
            .collect()
    };
    // The state first: a link that is not the answer to our request (an old tab, another program, a web page)
    // must not be able to end or steer the sign-in.
    match values("state").as_slice() {
        [s] if s == expected_state => {}
        _ => return Err(Error::StateMismatch),
    }
    match values("api_url").as_slice() {
        [a] if is_exact_api_url(a) => {
            crate::text::parse_broker_url(a).map_err(|_| Error::LinkInvalid)
        }
        _ => Err(Error::LinkInvalid),
    }
}

/// The broker's web page, for "Open broker": the approval site's address the broker reports (`web_url` in its
/// config), else the address the user typed when it turned out to be the approval site. The client API URL the
/// app signs in at is not it. Each must be an exact `https://` address (or `http://` to this computer), as an
/// `api_url` must; anything else counts as unknown.
pub fn web_url(reported: Option<&str>, typed_site: Option<&str>) -> Option<String> {
    [reported, typed_site]
        .into_iter()
        .flatten()
        .filter(|u| is_exact_api_url(u))
        .find_map(|u| crate::text::parse_broker_url(u).ok())
}

fn is_exact_api_url(a: &str) -> bool {
    (a.starts_with("https://") || a.starts_with("http://"))
        && a.bytes()
            .all(|b| (0x21..=0x7e).contains(&b) && !matches!(b, b'@' | b'?' | b'#' | b'\\'))
}

#[cfg(test)]
mod tests {
    use super::*;
    use crate::http::{json, FakeTransport, NetError, Response};

    const CONFIG: &str =
        r#"{"issuer": "https://idp/", "client_id": "c", "scopes": ["openid"], "api_version": 1}"#;

    fn html(status: u16) -> Result<Response, NetError> {
        Ok(Response {
            status,
            headers: vec![("Content-Type".into(), "text/html".into())],
            body: b"<!doctype html><title>Sign in</title>".to_vec(),
        })
    }

    #[test]
    fn the_web_page_is_the_reported_site_then_the_typed_one() {
        assert_eq!(
            web_url(
                Some("https://broker.example"),
                Some("https://typed.example/")
            )
            .as_deref(),
            Some("https://broker.example/")
        );
        assert_eq!(
            web_url(None, Some("https://typed.example/")).as_deref(),
            Some("https://typed.example/")
        );
        assert_eq!(
            web_url(Some("https://broker.example/asb"), None).as_deref(),
            Some("https://broker.example/asb")
        );
        assert_eq!(web_url(None, None), None);
        // A reported address that isn't plain is skipped, not opened.
        for bad in [
            "javascript:alert(1)",
            "http://broker.example",
            "https://u@broker.example",
            "https://broker.example/?x",
            "https://broker.example/#x",
            "broker.example",
            "",
        ] {
            assert_eq!(web_url(Some(bad), None), None, "{bad}");
            assert_eq!(
                web_url(Some(bad), Some("https://typed.example/")).as_deref(),
                Some("https://typed.example/"),
                "{bad}"
            );
        }
        assert_eq!(
            web_url(Some("http://127.0.0.1:8080"), None).as_deref(),
            Some("http://127.0.0.1:8080/")
        );
    }

    #[test]
    fn a_config_without_web_url_still_parses() {
        let c: crate::ApproverConfig = serde_json::from_str(CONFIG).unwrap();
        assert_eq!(c.web_url, None);
        let with = CONFIG.replace("}", r#", "web_url": "https://broker.example"}"#);
        let c: crate::ApproverConfig = serde_json::from_str(&with).unwrap();
        assert_eq!(c.web_url.as_deref(), Some("https://broker.example"));
    }

    #[test]
    fn the_client_api_answers_its_config() {
        let t = FakeTransport::new(|_| json(200, CONFIG));
        match probe("https://api.example/", t.as_ref()).unwrap() {
            Probe::Api(c) => assert_eq!(c.client_id, "c"),
            p => panic!("{p:?}"),
        }
        assert_eq!(
            t.requests()[0].url,
            "https://api.example/v1/approver/config"
        );
        assert_eq!(t.requests()[0].header_value("Authorization"), None);
    }

    #[test]
    fn a_sign_in_proxy_or_web_page_is_not_the_api() {
        for answer in [
            Ok(Response {
                status: 302,
                headers: vec![(
                    "Location".into(),
                    "https://idp/outpost.goauthentik.io/start".into(),
                )],
                body: vec![],
            }),
            html(200),
            html(403),
            html(404),
            json(404, ""),
            // bare JSON values that are not objects: a proxy's plain-text status, say
            json(403, "403"),
            json(404, "null"),
            json(200, "true"),
            json(502, "\"bad gateway\""),
        ] {
            let t = FakeTransport::new(move |_| answer.clone());
            assert_eq!(
                probe("https://broker.example", t.as_ref()),
                Ok(Probe::NotApi)
            );
        }
    }

    #[test]
    fn json_errors_are_the_api_speaking() {
        let t = FakeTransport::new(|_| json(404, r#"{"error": "not found"}"#));
        assert_eq!(probe("https://b", t.as_ref()), Err(Error::Http(404)));
        let t = FakeTransport::new(|_| json(401, r#"{"error": "unauthorized"}"#));
        assert_eq!(probe("https://b", t.as_ref()), Err(Error::Http(401)));
        let t = FakeTransport::new(|_| json(200, r#"{"unexpected": true}"#));
        assert_eq!(probe("https://b", t.as_ref()), Err(Error::InvalidResponse));
        let t = FakeTransport::new(|_| Err(NetError));
        assert_eq!(probe("https://b", t.as_ref()), Err(Error::Network));
    }

    #[test]
    fn link_url_carries_the_state() {
        assert_eq!(
            link_url("https://broker.example/", "abc_-1"),
            "https://broker.example/approver/link?state=abc_-1"
        );
    }

    #[test]
    fn the_link_gives_the_api_url_only_for_our_state() {
        let ok = "asb-approver://link?state=s1&api_url=https%3A%2F%2Fsecrets-api.example.com";
        assert!(is_link(ok));
        assert!(!is_link("asb-approver://callback?code=x&state=s1"));
        assert!(!is_link("https://link/?state=s1"));
        assert_eq!(
            api_url(ok, "s1"),
            Ok("https://secrets-api.example.com/".to_string())
        );
        assert_eq!(api_url(ok, "s2"), Err(Error::StateMismatch));
        assert_eq!(
            api_url("asb-approver://link?api_url=https%3A%2F%2Fa.example", "s1"),
            Err(Error::StateMismatch)
        );
        assert_eq!(
            api_url(
                "asb-approver://link?state=s1&state=s1&api_url=https%3A%2F%2Fa.example",
                "s1"
            ),
            Err(Error::StateMismatch)
        );
        assert_eq!(
            api_url(
                "asb-approver://link?state&state=s1&api_url=https%3A%2F%2Fa.example",
                "s1"
            ),
            Err(Error::StateMismatch)
        );
        assert_eq!(
            api_url(
                "asb-approver://link?state=s1&api_url=http%3A%2F%2F127.0.0.1%3A8800",
                "s1"
            ),
            Ok("http://127.0.0.1:8800/".to_string())
        );
    }

    #[test]
    fn the_link_refuses_unusable_api_urls() {
        for bad in [
            "asb-approver://link?state=s1",
            "asb-approver://link?state=s1&api_url=",
            "asb-approver://link?state=s1&api_url=secrets-api.example.com",
            "asb-approver://link?state=s1&api_url=http%3A%2F%2Fsecrets-api.example.com",
            "asb-approver://link?state=s1&api_url=javascript%3Aalert(1)",
            "asb-approver://link?state=s1&api_url=https%3A%2F%2Fa.example&api_url=https%3A%2F%2Fb.example",
            "asb-approver://callback?state=s1&api_url=https%3A%2F%2Fa.example",
            // a valueless duplicate still counts
            "asb-approver://link?state=s1&api_url&api_url=https%3A%2F%2Fa.example",
            // user info, even empty, and what it can hide
            "asb-approver://link?state=s1&api_url=https%3A%2F%2Fbroker.example%40evil.example",
            "asb-approver://link?state=s1&api_url=https%3A%2F%2F%40evil.example",
            "asb-approver://link?state=s1&api_url=http%3A%2F%2Fuser%3Apass%40127.0.0.1%3A8800",
            // a query or fragment, even empty
            "asb-approver://link?state=s1&api_url=https%3A%2F%2Fa.example%2F%3Fx%3D1",
            "asb-approver://link?state=s1&api_url=https%3A%2F%2Fa.example%3F",
            "asb-approver://link?state=s1&api_url=https%3A%2F%2Fa.example%23top",
            "asb-approver://link?state=s1&api_url=https%3A%2F%2Fa.example%23",
            // a backslash, whitespace, non-ASCII, a scheme that is not spelled exactly
            "asb-approver://link?state=s1&api_url=https%3A%2F%2Fa.example%5Cb",
            "asb-approver://link?state=s1&api_url=%20https%3A%2F%2Fa.example",
            "asb-approver://link?state=s1&api_url=https%3A%2F%2Fa.example%20",
            "asb-approver://link?state=s1&api_url=https%3A%2F%2Fa.example%2F%E2%80%AE",
            "asb-approver://link?state=s1&api_url=HTTPS%3A%2F%2Fa.example",
        ] {
            assert_eq!(api_url(bad, "s1"), Err(Error::LinkInvalid), "{bad}");
        }
    }
}
