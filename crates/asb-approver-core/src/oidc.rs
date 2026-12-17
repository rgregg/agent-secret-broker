//! Authorization code + PKCE (S256) sign-in for a public client, and refresh with rotation.
//!
//! The browser part lives in the app: it opens `authorize_url` in the system browser, receives the
//! `asb-approver://callback?...` redirect (the .desktop file's scheme handler), passes it to
//! `authorization_code`, then calls `exchange`.

use crate::api::TokenProvider;
use crate::error::Error;
use crate::http::{form, form_escape, Request, Transport};
use crate::models::{ApproverConfig, OidcEndpoints, Tokens};
use crate::pkce::Pkce;
use crate::store::TokenStore;
use serde::Deserialize;
use std::sync::{Arc, Mutex};
use std::time::{SystemTime, UNIX_EPOCH};

pub const REDIRECT_URI: &str = "asb-approver://callback";
pub const CALLBACK_SCHEME: &str = "asb-approver";

/// Refresh proactively when the access token expires within this many seconds. A broker under an
/// invalid-token flood answers 429 rather than 401, so waiting for a 401 is not enough.
pub const REFRESH_LEEWAY: f64 = 60.0;

pub type Clock = Arc<dyn Fn() -> f64 + Send + Sync>;

pub fn system_clock() -> Clock {
    Arc::new(|| {
        SystemTime::now()
            .duration_since(UNIX_EPOCH)
            .map(|d| d.as_secs_f64())
            .unwrap_or(0.0)
    })
}

#[derive(Deserialize)]
struct DiscoveryDocument {
    issuer: String,
    authorization_endpoint: String,
    token_endpoint: String,
    #[serde(default)]
    end_session_endpoint: Option<String>,
    #[serde(default)]
    revocation_endpoint: Option<String>,
}

#[derive(Deserialize)]
struct TokenResponse {
    access_token: String,
    #[serde(default)]
    expires_in: Option<f64>,
    #[serde(default)]
    refresh_token: Option<String>,
    #[serde(default)]
    id_token: Option<String>,
}

pub fn is_https(u: &str) -> bool {
    url::Url::parse(u)
        .map(|p| p.scheme() == "https" && p.host_str().is_some_and(|h| !h.is_empty()))
        .unwrap_or(false)
}

/// Fetches the discovery document. Its `issuer` must equal `issuer` exactly and the authorization and token
/// endpoints must be https.
pub fn discover(issuer: &str, transport: &dyn Transport) -> Result<OidcEndpoints, Error> {
    if !is_https(issuer) {
        return Err(Error::DiscoveryFailed);
    }
    let url = format!(
        "{}/.well-known/openid-configuration",
        issuer.trim_end_matches('/')
    );
    let resp = transport
        .send(&Request::new("GET", url))
        .map_err(|_| Error::Network)?;
    if resp.status != 200 {
        return Err(Error::DiscoveryFailed);
    }
    let doc: DiscoveryDocument =
        serde_json::from_slice(&resp.body).map_err(|_| Error::DiscoveryFailed)?;
    if doc.issuer != issuer
        || !is_https(&doc.authorization_endpoint)
        || !is_https(&doc.token_endpoint)
    {
        return Err(Error::DiscoveryFailed);
    }
    Ok(OidcEndpoints {
        authorization_endpoint: doc.authorization_endpoint,
        token_endpoint: doc.token_endpoint,
        end_session_endpoint: doc.end_session_endpoint,
        revocation_endpoint: doc.revocation_endpoint,
    })
}

/// The URL to open in the browser.
pub fn authorize_url(
    config: &ApproverConfig,
    endpoints: &OidcEndpoints,
    state: &str,
    pkce: &Pkce,
) -> String {
    let scope = config.scopes.join(" ");
    let params = [
        ("response_type", "code"),
        ("client_id", config.client_id.as_str()),
        ("redirect_uri", REDIRECT_URI),
        ("scope", scope.as_str()),
        ("state", state),
        ("code_challenge", pkce.challenge.as_str()),
        ("code_challenge_method", Pkce::METHOD),
    ];
    let mut s = endpoints.authorization_endpoint.clone();
    let mut sep = if s.contains('?') {
        if s.ends_with('?') || s.ends_with('&') {
            ""
        } else {
            "&"
        }
    } else {
        "?"
    };
    for (k, v) in params {
        s.push_str(sep);
        s.push_str(&form_escape(k));
        s.push('=');
        s.push_str(&form_escape(v));
        sep = "&";
    }
    s
}

/// Whether a URL handed to the app is our redirect (`asb-approver://callback...`).
pub fn is_callback(uri: &str) -> bool {
    url::Url::parse(uri)
        .map(|u| u.scheme() == CALLBACK_SCHEME && u.host_str() == Some("callback"))
        .unwrap_or(false)
}

/// The authorization code from the redirect, after checking `state`.
pub fn authorization_code(callback: &str, expected_state: &str) -> Result<String, Error> {
    let u = url::Url::parse(callback).map_err(|_| Error::OidcInvalidResponse)?;
    let value = |name: &str| {
        u.query_pairs()
            .find(|(k, _)| k == name)
            .map(|(_, v)| v.into_owned())
    };
    // The state first: a callback that is not the answer to our request (an old tab, another program) must
    // not be able to end the sign-in, not even with an `error`.
    match value("state") {
        Some(s) if s == expected_state => {}
        _ => return Err(Error::StateMismatch),
    }
    if let Some(err) = value("error") {
        return Err(Error::AuthorizationFailed(err));
    }
    match value("code") {
        Some(c) if !c.is_empty() => Ok(c),
        _ => Err(Error::OidcInvalidResponse),
    }
}

struct Inner {
    tokens: Option<Tokens>,
    /// Counts sessions: sign-in and sign-out each start a new one. A refresh records the epoch it started in
    /// and its result is applied only if that is still the current one, so a refresh that finishes after a
    /// sign-out (or a new sign-in) can never bring the old session back.
    epoch: u64,
}

pub struct OidcClient {
    pub config: ApproverConfig,
    pub endpoints: OidcEndpoints,
    transport: Arc<dyn Transport>,
    store: Arc<dyn TokenStore>,
    inner: Mutex<Inner>,
    /// One refresh at a time: with rotation, a second refresh using the same refresh token would be refused.
    refresh_lock: Mutex<()>,
    now: Clock,
}

impl OidcClient {
    /// Loads the stored tokens (this may block on the Secret Service).
    pub fn new(
        config: ApproverConfig,
        endpoints: OidcEndpoints,
        store: Arc<dyn TokenStore>,
        transport: Arc<dyn Transport>,
        now: Clock,
    ) -> OidcClient {
        let tokens = store.load();
        OidcClient {
            config,
            endpoints,
            transport,
            store,
            inner: Mutex::new(Inner { tokens, epoch: 0 }),
            refresh_lock: Mutex::new(()),
            now,
        }
    }

    pub fn is_signed_in(&self) -> bool {
        self.inner.lock().unwrap().tokens.is_some()
    }

    /// Exchanges the authorization code (with the PKCE verifier) and stores the tokens.
    pub fn exchange(&self, code: &str, pkce: &Pkce) -> Result<(), Error> {
        let r = self.token_request(&[
            ("grant_type", "authorization_code"),
            ("code", code),
            ("redirect_uri", REDIRECT_URI),
            ("client_id", &self.config.client_id),
            ("code_verifier", &pkce.verifier),
        ])?;
        let t = self.tokens_from(r, None);
        let mut inner = self.inner.lock().unwrap();
        inner.epoch += 1;
        inner.tokens = Some(t.clone());
        self.store.save(&t);
        Ok(())
    }

    /// Forgets the session (the Secret Service item too).
    pub fn sign_out(&self) {
        let mut inner = self.inner.lock().unwrap();
        self.sign_out_locked(&mut inner);
    }

    fn sign_out_locked(&self, inner: &mut Inner) {
        inner.epoch += 1;
        inner.tokens = None;
        self.store.clear();
    }

    fn refresh(&self) -> Result<Tokens, Error> {
        let (seen, seen_epoch) = {
            let i = self.inner.lock().unwrap();
            (i.tokens.as_ref().map(|t| t.access_token.clone()), i.epoch)
        };
        let _one = self.refresh_lock.lock().unwrap();
        let (current, epoch) = {
            let i = self.inner.lock().unwrap();
            (i.tokens.clone(), i.epoch)
        };
        if epoch != seen_epoch {
            return current.ok_or(Error::SignInRequired); // the session changed while we waited
        }
        if let Some(t) = &current {
            if Some(&t.access_token) != seen.as_ref() {
                return Ok(t.clone()); // another caller refreshed while we waited: share its result
            }
        }
        let Some(refresh_token) = current.and_then(|t| t.refresh_token) else {
            let mut i = self.inner.lock().unwrap();
            if i.epoch == epoch {
                self.sign_out_locked(&mut i);
            }
            return Err(Error::SignInRequired);
        };
        let result = self
            .token_request(&[
                ("grant_type", "refresh_token"),
                ("refresh_token", &refresh_token),
                ("client_id", &self.config.client_id),
            ])
            .map_err(|e| match e {
                // invalid_grant: revoked, expired or reused
                Error::TokenRequestFailed(400 | 401) => Error::SignInRequired,
                e => e,
            });
        let mut i = self.inner.lock().unwrap();
        if i.epoch != epoch {
            // The session changed while the refresh ran: its result is discarded.
            return i.tokens.clone().ok_or(Error::SignInRequired);
        }
        match result {
            Ok(r) => {
                let fresh = self.tokens_from(r, Some(refresh_token));
                i.tokens = Some(fresh.clone());
                self.store.save(&fresh);
                Ok(fresh)
            }
            Err(Error::SignInRequired) => {
                self.sign_out_locked(&mut i);
                Err(Error::SignInRequired)
            }
            Err(e) => Err(e),
        }
    }

    fn tokens_from(&self, r: TokenResponse, previous_refresh: Option<String>) -> Tokens {
        Tokens {
            access_token: r.access_token,
            refresh_token: r.refresh_token.or(previous_refresh),
            expires_at: r.expires_in.map(|s| (self.now)() + s),
            id_token: r.id_token,
        }
    }

    fn token_request(&self, pairs: &[(&str, &str)]) -> Result<TokenResponse, Error> {
        let req = Request::new("POST", self.endpoints.token_endpoint.clone())
            .body("application/x-www-form-urlencoded", form(pairs));
        let resp = self.transport.send(&req).map_err(|_| Error::Network)?;
        if !resp.ok() {
            return Err(Error::TokenRequestFailed(resp.status));
        }
        match serde_json::from_slice::<TokenResponse>(&resp.body) {
            Ok(r) if !r.access_token.is_empty() => Ok(r),
            _ => Err(Error::OidcInvalidResponse),
        }
    }
}

impl TokenProvider for OidcClient {
    fn access_token(&self) -> Result<String, Error> {
        let t = self
            .inner
            .lock()
            .unwrap()
            .tokens
            .clone()
            .ok_or(Error::SignInRequired)?;
        let now = (self.now)();
        let Some(exp) = t.expires_at else {
            return Ok(t.access_token);
        };
        if now < exp - REFRESH_LEEWAY {
            return Ok(t.access_token);
        }
        if t.refresh_token.is_none() {
            return if now < exp {
                Ok(t.access_token)
            } else {
                Err(Error::SignInRequired)
            };
        }
        match self.refresh() {
            Ok(fresh) => Ok(fresh.access_token),
            // A transient failure (network, 5xx) while the token is still valid: use it for now.
            Err(e) if e != Error::SignInRequired && now < exp => Ok(t.access_token),
            Err(e) => Err(e),
        }
    }

    fn refresh_after_401(&self) -> Result<String, Error> {
        self.refresh().map(|t| t.access_token)
    }

    fn rejected(&self, token: &str) {
        let mut i = self.inner.lock().unwrap();
        // Only the session that sent `token`: a sign-in or refresh since then is left alone.
        if i.tokens.as_ref().is_some_and(|t| t.access_token == token) {
            self.sign_out_locked(&mut i);
        }
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    use crate::http::{json, FakeTransport};
    use crate::store::MemoryTokenStore;

    fn config() -> ApproverConfig {
        ApproverConfig {
            issuer: "https://idp.example/app/".into(),
            client_id: "client 1".into(),
            scopes: vec!["openid".into(), "offline_access".into()],
            api_version: 1,
            web_url: None,
        }
    }

    fn endpoints() -> OidcEndpoints {
        OidcEndpoints {
            authorization_endpoint: "https://idp.example/authorize".into(),
            token_endpoint: "https://idp.example/token".into(),
            end_session_endpoint: None,
            revocation_endpoint: None,
        }
    }

    fn tokens(access: &str, refresh: Option<&str>, expires_at: Option<f64>) -> Tokens {
        Tokens {
            access_token: access.into(),
            refresh_token: refresh.map(Into::into),
            expires_at,
            id_token: None,
        }
    }

    fn client(t: Arc<FakeTransport>, store: Arc<MemoryTokenStore>, now: f64) -> OidcClient {
        OidcClient::new(config(), endpoints(), store, t, Arc::new(move || now))
    }

    fn body_of(r: &Request) -> String {
        String::from_utf8(r.body.clone().unwrap()).unwrap()
    }

    #[test]
    fn discovery_checks_issuer_and_https() {
        let good = r#"{"issuer": "https://idp.example/app/", "authorization_endpoint": "https://idp.example/a",
                      "token_endpoint": "https://idp.example/t"}"#;
        let t = FakeTransport::new(move |_| json(200, good));
        let e = discover("https://idp.example/app/", t.as_ref()).unwrap();
        assert_eq!(e.token_endpoint, "https://idp.example/t");
        assert_eq!(
            t.requests()[0].url,
            "https://idp.example/app/.well-known/openid-configuration"
        );

        assert_eq!(
            discover("https://idp.example/other/", t.as_ref()),
            Err(Error::DiscoveryFailed)
        );
        assert_eq!(
            discover("http://idp.example/app/", t.as_ref()),
            Err(Error::DiscoveryFailed)
        );
        let plain = r#"{"issuer": "https://i/", "authorization_endpoint": "http://i/a", "token_endpoint": "https://i/t"}"#;
        let t = FakeTransport::new(move |_| json(200, plain));
        assert_eq!(
            discover("https://i/", t.as_ref()),
            Err(Error::DiscoveryFailed)
        );
        let t = FakeTransport::new(|_| json(404, ""));
        assert_eq!(
            discover("https://i/", t.as_ref()),
            Err(Error::DiscoveryFailed)
        );
    }

    #[test]
    fn authorize_url_carries_pkce_and_escapes() {
        let p = Pkce::with_verifier("dBjftJeZ4CVP-mB92K27uhbUJU1p1r_wW1gFWFOEjXk");
        let u = authorize_url(&config(), &endpoints(), "st", &p);
        assert_eq!(
            u,
            "https://idp.example/authorize?response_type=code&client_id=client%201\
             &redirect_uri=asb-approver%3A%2F%2Fcallback&scope=openid%20offline_access&state=st\
             &code_challenge=E9Melhoa2OwvFrEMTJguCHaoeK1t8URWbuGJSstw-cM&code_challenge_method=S256"
        );
        let mut e = endpoints();
        e.authorization_endpoint = "https://idp.example/authorize?tenant=x".into();
        assert!(authorize_url(&config(), &e, "st", &p)
            .starts_with("https://idp.example/authorize?tenant=x&response_type=code"));
    }

    #[test]
    fn callback_parsing() {
        assert!(is_callback("asb-approver://callback?code=1&state=2"));
        assert!(!is_callback("asb-approver://other?code=1"));
        assert!(!is_callback("https://callback/"));
        assert_eq!(
            authorization_code("asb-approver://callback?code=abc&state=s1", "s1"),
            Ok("abc".into())
        );
        assert_eq!(
            authorization_code("asb-approver://callback?code=abc&state=s2", "s1"),
            Err(Error::StateMismatch)
        );
        assert_eq!(
            authorization_code("asb-approver://callback?code=abc", "s1"),
            Err(Error::StateMismatch)
        );
        assert_eq!(
            authorization_code("asb-approver://callback?error=access_denied&state=s1", "s1"),
            Err(Error::AuthorizationFailed("access_denied".into()))
        );
        // An error without our state is not an answer to our request.
        assert_eq!(
            authorization_code("asb-approver://callback?error=access_denied", "s1"),
            Err(Error::StateMismatch)
        );
        assert_eq!(
            authorization_code("asb-approver://callback?state=s1", "s1"),
            Err(Error::OidcInvalidResponse)
        );
    }

    #[test]
    fn exchange_stores_tokens() {
        let t = FakeTransport::new(|_| {
            json(
                200,
                r#"{"access_token": "a1", "refresh_token": "r1", "expires_in": 300, "token_type": "Bearer"}"#,
            )
        });
        let store = Arc::new(MemoryTokenStore::default());
        let c = client(t.clone(), store.clone(), 1000.0);
        assert!(!c.is_signed_in());
        c.exchange("code1", &Pkce::with_verifier("v")).unwrap();
        assert_eq!(store.load(), Some(tokens("a1", Some("r1"), Some(1300.0))));
        let body = body_of(&t.requests()[0]);
        assert!(body.contains("grant_type=authorization_code") && body.contains("code_verifier=v"));
        assert!(body.contains("redirect_uri=asb-approver%3A%2F%2Fcallback"));
    }

    #[test]
    fn a_valid_token_is_used_without_refresh() {
        let t = FakeTransport::new(|_| panic!("no network expected"));
        let store = Arc::new(MemoryTokenStore::new(Some(tokens(
            "a",
            Some("r"),
            Some(2000.0),
        ))));
        assert_eq!(client(t, store, 1000.0).access_token(), Ok("a".into()));
    }

    #[test]
    fn a_token_near_expiry_is_refreshed_and_the_refresh_token_kept_when_not_rotated() {
        let t = FakeTransport::new(|_| json(200, r#"{"access_token": "a2", "expires_in": 600}"#));
        let store = Arc::new(MemoryTokenStore::new(Some(tokens(
            "a1",
            Some("r1"),
            Some(1030.0),
        ))));
        let c = client(t.clone(), store.clone(), 1000.0);
        assert_eq!(c.access_token(), Ok("a2".into()));
        assert_eq!(store.load(), Some(tokens("a2", Some("r1"), Some(1600.0))));
        assert!(body_of(&t.requests()[0]).contains("refresh_token=r1"));
    }

    #[test]
    fn a_refused_refresh_signs_out() {
        let t = FakeTransport::new(|_| json(400, r#"{"error": "invalid_grant"}"#));
        let store = Arc::new(MemoryTokenStore::new(Some(tokens(
            "a1",
            Some("r1"),
            Some(1030.0),
        ))));
        let c = client(t, store.clone(), 1000.0);
        assert_eq!(c.access_token(), Err(Error::SignInRequired));
        assert!(!c.is_signed_in());
        assert_eq!(store.load(), None);
    }

    #[test]
    fn a_transient_refresh_failure_uses_the_still_valid_token() {
        let t = FakeTransport::new(|_| json(502, ""));
        let store = Arc::new(MemoryTokenStore::new(Some(tokens(
            "a1",
            Some("r1"),
            Some(1030.0),
        ))));
        let c = client(t, store.clone(), 1000.0);
        assert_eq!(c.access_token(), Ok("a1".into()));
        assert!(c.is_signed_in());
        // expired: the failure is reported
        let t = FakeTransport::new(|_| json(502, ""));
        let c = OidcClient::new(config(), endpoints(), store, t, Arc::new(|| 2000.0));
        assert_eq!(c.access_token(), Err(Error::TokenRequestFailed(502)));
    }

    #[test]
    fn without_a_refresh_token_an_expired_token_means_sign_in() {
        let t = FakeTransport::new(|_| panic!("no network expected"));
        let store = Arc::new(MemoryTokenStore::new(Some(tokens(
            "a1",
            None,
            Some(1030.0),
        ))));
        assert_eq!(
            client(t.clone(), store.clone(), 1000.0).access_token(),
            Ok("a1".into())
        );
        assert_eq!(
            client(t, store, 1100.0).access_token(),
            Err(Error::SignInRequired)
        );
    }

    #[test]
    fn a_401_refresh_after_another_caller_refreshed_reuses_its_result() {
        // Two callers got a 401 with the same token at the same time: one refresh, both get its token.
        let t = FakeTransport::new(|_| {
            std::thread::sleep(std::time::Duration::from_millis(200));
            json(200, r#"{"access_token": "a2", "refresh_token": "r2"}"#)
        });
        let store = Arc::new(MemoryTokenStore::new(Some(tokens("a1", Some("r1"), None))));
        let c = Arc::new(client(t.clone(), store, 1000.0));
        let threads: Vec<_> = (0..2)
            .map(|_| {
                let c = c.clone();
                std::thread::spawn(move || c.refresh_after_401())
            })
            .collect();
        for th in threads {
            assert_eq!(th.join().unwrap(), Ok("a2".into()));
        }
        assert_eq!(t.requests().len(), 1);
        assert!(body_of(&t.requests()[0]).contains("refresh_token=r1"));
        // a later 401 refreshes again, with the rotated refresh token
        assert_eq!(c.refresh_after_401(), Ok("a2".into()));
        assert!(body_of(&t.requests()[1]).contains("refresh_token=r2"));
    }

    #[test]
    fn sign_out_clears_the_store() {
        let t = FakeTransport::new(|_| panic!());
        let store = Arc::new(MemoryTokenStore::new(Some(tokens("a1", Some("r1"), None))));
        let c = client(t, store.clone(), 0.0);
        c.sign_out();
        assert_eq!(store.load(), None);
        assert_eq!(c.access_token(), Err(Error::SignInRequired));
    }

    #[test]
    fn a_rejected_token_forgets_its_session_only() {
        let t = FakeTransport::new(|_| panic!());
        let store = Arc::new(MemoryTokenStore::new(Some(tokens("a1", Some("r1"), None))));
        let c = client(t, store.clone(), 0.0);
        c.rejected("a0"); // an older token: a refresh happened since, so nothing changes
        assert!(c.is_signed_in());
        assert!(store.load().is_some());
        c.rejected("a1");
        assert!(!c.is_signed_in());
        assert_eq!(store.load(), None);
    }

    #[test]
    fn a_second_401_clears_the_stored_tokens() {
        use crate::api::ApiClient;
        let t = FakeTransport::new(|r| {
            if r.url.ends_with("/token") {
                json(200, r#"{"access_token": "a2", "expires_in": 3600}"#)
            } else {
                json(401, "")
            }
        });
        let store = Arc::new(MemoryTokenStore::new(Some(tokens("a1", Some("r1"), None))));
        let c = Arc::new(client(t.clone(), store.clone(), 0.0));
        let api = ApiClient::new("https://b", c.clone(), t);
        assert_eq!(api.pending(None, 0).map(|_| ()), Err(Error::SignInRequired));
        assert!(!c.is_signed_in());
        assert_eq!(store.load(), None);
    }
}
