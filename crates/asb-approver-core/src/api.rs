//! The broker's `/v1/approver/*` API on its client listener.

use crate::error::Error;
use crate::http::{Request, Response, Transport};
use crate::models::{ApproverConfig, DecideResult, Decision, PendingPage, Reviewed};
use serde::de::DeserializeOwned;
use std::sync::Arc;
use std::time::Duration;

/// Supplies the bearer token for the approver API. `oidc::OidcClient` is the real one.
pub trait TokenProvider: Send + Sync {
    /// A token to send now (refreshed first when it is about to expire).
    fn access_token(&self) -> Result<String, Error>;
    /// The broker answered 401: refresh once and return the new token, or `Error::SignInRequired` when the
    /// session cannot be refreshed.
    fn refresh_after_401(&self) -> Result<String, Error>;
    /// The broker refused `token` even after a refresh: the identity is not accepted (for example a changed
    /// `allowed_user`). Forget the session, including the stored tokens, if `token` is still its token.
    fn rejected(&self, token: &str);
}

pub struct ApiClient {
    base_url: String,
    tokens: Arc<dyn TokenProvider>,
    transport: Arc<dyn Transport>,
    device: Option<String>,
}

/// What a display ack says about the banner just posted (the broker's `presence.ALERTS`). Only `Shown` and
/// `BreaksFocus` let the broker keep the other notifications (the phone's) back.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum Alert {
    /// Posted, and nothing (Do Not Disturb, a Focus) is known to hide it.
    Shown,
    /// Posted at a level that gets through Do Not Disturb / Focus.
    BreaksFocus,
    /// Posted, but Do Not Disturb hides it.
    Silenced,
    /// Posted, and whether something hides it is not known.
    Unknown,
}

impl Alert {
    pub fn as_str(self) -> &'static str {
        match self {
            Alert::Shown => "shown",
            Alert::BreaksFocus => "breaks_focus",
            Alert::Silenced => "silenced",
            Alert::Unknown => "unknown",
        }
    }
}

impl ApiClient {
    pub fn new(
        base_url: &str,
        tokens: Arc<dyn TokenProvider>,
        transport: Arc<dyn Transport>,
    ) -> ApiClient {
        ApiClient {
            base_url: base_url.to_string(),
            tokens,
            transport,
            device: None,
        }
    }

    /// Names this computer on every long poll (`device=`), so the broker knows this device is polling: only then
    /// can its presence keep the phone's notification back. An invalid label is not sent.
    pub fn with_device(mut self, device: &str) -> ApiClient {
        self.device = is_valid_device(device).then(|| device.to_string());
        self
    }

    pub fn base_url(&self) -> &str {
        &self.base_url
    }

    /// `GET /v1/approver/config` (no auth), before any token exists.
    pub fn fetch_config(
        base_url: &str,
        transport: &dyn Transport,
    ) -> Result<ApproverConfig, Error> {
        let resp = send(
            transport,
            &Request::new("GET", endpoint(base_url, "/v1/approver/config", &[])),
        )?;
        Self::config_from(&resp)
    }

    /// The configuration from a `/v1/approver/config` answer, or the error its status means.
    pub fn config_from(resp: &Response) -> Result<ApproverConfig, Error> {
        if !resp.ok() {
            return Err(failure(resp));
        }
        decode(resp)
    }

    /// `GET /v1/approver/pending?since=&wait=`. Answers at once when `since` is `None` or not the broker's
    /// current version; otherwise blocks up to `wait` seconds (the broker caps it at 25). A `Retry-After` on
    /// the answer (the waiter cap) comes back as `PendingPage::retry_after`.
    pub fn pending(&self, since: Option<i64>, wait: u64) -> Result<PendingPage, Error> {
        let mut query = Vec::new();
        if let Some(s) = since {
            query.push(("since", s.max(0).to_string()));
        }
        query.push(("wait", wait.to_string()));
        query.push(("api", API_LEVEL.to_string()));
        if let Some(d) = &self.device {
            query.push(("device", d.clone()));
        }
        let url = endpoint(&self.base_url, "/v1/approver/pending", &query);
        let resp = self.authorized(|token| {
            Request::new("GET", url.clone())
                .header("Authorization", &format!("Bearer {token}"))
                .timeout(Duration::from_secs(wait + 15))
        })?;
        if !resp.ok() {
            return Err(failure(&resp));
        }
        let mut page: PendingPage = decode(&resp)?;
        page.retry_after = retry_after(&resp);
        Ok(page)
    }

    /// `POST /v1/approver/decide`. `device` is sent only when it is a valid label; the broker refuses the
    /// whole decision otherwise. `reviewed` is the review the user was shown (API level 2).
    pub fn decide(
        &self,
        id: &str,
        d: Decision,
        device: &str,
        reviewed: Option<&Reviewed>,
        choices: Option<&serde_json::Map<String, serde_json::Value>>,
    ) -> Result<DecideResult, Error> {
        let body = serde_json::to_vec(&decide_body(id, d, device, reviewed, choices))
            .expect("a JSON object");
        let url = endpoint(&self.base_url, "/v1/approver/decide", &[]);
        let resp = self.authorized(|token| {
            Request::new("POST", url.clone())
                .header("Authorization", &format!("Bearer {token}"))
                .body("application/json", body.clone())
        })?;
        match resp.status {
            200..=299 => Ok(DecideResult::Ok),
            410 => Ok(DecideResult::AlreadyDecided),
            404 => Ok(DecideResult::NotFound),
            400 => Ok(DecideResult::Refused),
            409 => Ok(DecideResult::Changed),
            _ => Err(failure(&resp)),
        }
    }

    /// `POST /v1/approver/yolo/off` with `{}`: turns YOLO mode off. `Ok(true)` when it was on. There is no way to
    /// turn it on from the app: that is the approval site's alone.
    pub fn yolo_off(&self) -> Result<bool, Error> {
        let url = endpoint(&self.base_url, "/v1/approver/yolo/off", &[]);
        let resp = self.authorized(|token| {
            Request::new("POST", url.clone())
                .header("Authorization", &format!("Bearer {token}"))
                .body("application/json", b"{}".to_vec())
        })?;
        if !resp.ok() {
            return Err(failure(&resp));
        }
        let v: serde_json::Value = decode(&resp)?;
        Ok(v.get("was_on").and_then(|w| w.as_bool()).unwrap_or(false))
    }

    /// `POST /v1/approver/grants/revoke` with `{"id"}`: ends an active timed approval early. `Ok(true)` when it
    /// ended, `Ok(false)` when it was no longer active (expired or revoked elsewhere).
    pub fn revoke_grant(&self, id: &str) -> Result<bool, Error> {
        let url = endpoint(&self.base_url, "/v1/approver/grants/revoke", &[]);
        let body = serde_json::to_vec(&serde_json::json!({ "id": id })).unwrap_or_default();
        let resp = self.authorized(|token| {
            Request::new("POST", url.clone())
                .header("Authorization", &format!("Bearer {token}"))
                .body("application/json", body.clone())
        })?;
        match resp.status {
            200..=299 => Ok(true),
            404 => Ok(false),
            _ => Err(failure(&resp)),
        }
    }

    /// `POST /v1/approver/presence` with `{"active", "device"?}`.
    pub fn presence(&self, active: bool, device: &str) -> Result<(), Error> {
        let mut obj = serde_json::Map::new();
        obj.insert("active".into(), active.into());
        if is_valid_device(device) {
            obj.insert("device".into(), device.into());
        }
        let body = serde_json::to_vec(&obj).expect("a JSON object");
        let url = endpoint(&self.base_url, "/v1/approver/presence", &[]);
        let resp = self.authorized(|token| {
            Request::new("POST", url.clone())
                .header("Authorization", &format!("Bearer {token}"))
                .body("application/json", body.clone())
        })?;
        if !resp.ok() {
            return Err(failure(&resp));
        }
        Ok(())
    }

    /// `POST /v1/approver/displayed` with `{"id", "device", "alert"}`: the banner for `id` was posted. Returns
    /// whether the broker now holds the other notifications for this device. Needs a valid device label.
    pub fn displayed(&self, id: &str, device: &str, alert: Alert) -> Result<bool, Error> {
        if !is_valid_device(device) {
            return Ok(false);
        }
        let body = serde_json::to_vec(&serde_json::json!({
            "id": id, "device": device, "alert": alert.as_str()
        }))
        .expect("a JSON object");
        let url = endpoint(&self.base_url, "/v1/approver/displayed", &[]);
        let resp = self.authorized(|token| {
            Request::new("POST", url.clone())
                .header("Authorization", &format!("Bearer {token}"))
                .body("application/json", body.clone())
        })?;
        if !resp.ok() {
            return Err(failure(&resp));
        }
        #[derive(serde::Deserialize)]
        struct Held {
            #[serde(default)]
            held: bool,
        }
        Ok(decode::<Held>(&resp).map(|h| h.held).unwrap_or(false))
    }

    /// Sends with the current token; on 401 refreshes once and retries once. A second 401 means the broker
    /// refuses this identity even with a fresh token: sign in again.
    fn authorized(&self, make: impl Fn(&str) -> Request) -> Result<Response, Error> {
        let token = self.tokens.access_token()?;
        let first = send(self.transport.as_ref(), &make(&token))?;
        if first.status != 401 {
            return Ok(first);
        }
        let fresh = self.tokens.refresh_after_401()?;
        let second = send(self.transport.as_ref(), &make(&fresh))?;
        if second.status == 401 {
            self.tokens.rejected(&fresh);
            return Err(Error::SignInRequired);
        }
        Ok(second)
    }
}

fn send(transport: &dyn Transport, req: &Request) -> Result<Response, Error> {
    transport.send(req).map_err(|_| Error::Network)
}

/// The approver API level this app speaks: 2 shows reviews (`PendingRequest::review`) and sends `reviewed`; 4 has
/// the two kinds (`risk`, `any`), timed or Always, and the quick prompt (`PendingRequest::quick`); 5 the page's
/// other choices (`PendingRequest::choices`).
pub const API_LEVEL: u32 = 5;

/// `choices` (level 5, `ChoicePicks::wire`) go with Approve (once) only: never a deny, a timed grant or an Always.
pub fn decide_body(
    id: &str,
    d: Decision,
    device: &str,
    reviewed: Option<&Reviewed>,
    choices: Option<&serde_json::Map<String, serde_json::Value>>,
) -> serde_json::Value {
    let mut body = serde_json::Map::new();
    body.insert("id".into(), id.into());
    match d {
        Decision::Deny => {
            body.insert("decision".into(), "deny".into());
        }
        Decision::Approve => {
            body.insert("decision".into(), "approve".into());
        }
        Decision::Grant(k, m) => {
            body.insert("decision".into(), "approve".into());
            body.insert("grant_minutes".into(), m.into());
            body.insert("grant_kind".into(), k.as_str().into());
        }
        Decision::Always(k) => {
            body.insert("decision".into(), "approve".into());
            body.insert("always".into(), true.into());
            body.insert("grant_kind".into(), k.as_str().into());
        }
    }
    if is_valid_device(device) {
        body.insert("device".into(), device.into());
    }
    if let (Some(r), false) = (reviewed, d == Decision::Deny) {
        body.insert("reviewed".into(), r.digest.clone().into());
        if r.confirmed {
            body.insert("confirmed".into(), true.into());
        }
    }
    if let (Some(c), Decision::Approve) = (choices.filter(|c| !c.is_empty()), d) {
        body.insert("choices".into(), serde_json::Value::Object(c.clone()));
    }
    serde_json::Value::Object(body)
}

/// `notify.DEVICE_RE` on the broker: `^[A-Za-z0-9_.:-]{1,64}$`.
pub fn is_valid_device(s: &str) -> bool {
    (1..=64).contains(&s.len())
        && s.bytes()
            .all(|b| b.is_ascii_alphanumeric() || matches!(b, b'_' | b'.' | b':' | b'-'))
}

/// `base` (trailing slashes dropped) + `path` + an escaped query.
pub fn endpoint(base: &str, path: &str, query: &[(&str, String)]) -> String {
    // A base with a query or fragment would swallow the path (`https://b/?x` + `/v1/...`): drop them.
    let base = base.split(['?', '#']).next().unwrap_or(base);
    let mut s = base.trim_end_matches('/').to_string();
    s.push_str(path);
    for (i, (k, v)) in query.iter().enumerate() {
        s.push(if i == 0 { '?' } else { '&' });
        s.push_str(&crate::http::form_escape(k));
        s.push('=');
        s.push_str(&crate::http::form_escape(v));
    }
    s
}

fn decode<T: DeserializeOwned>(resp: &Response) -> Result<T, Error> {
    serde_json::from_slice(&resp.body).map_err(|_| Error::InvalidResponse)
}

fn retry_after(resp: &Response) -> Option<f64> {
    let s: f64 = resp.header("Retry-After")?.trim().parse().ok()?;
    (s >= 0.0 && s.is_finite()).then_some(s)
}

fn failure(resp: &Response) -> Error {
    match resp.status {
        429 => Error::RateLimited {
            retry_after: retry_after(resp).unwrap_or(60.0),
        },
        503 => Error::Unavailable {
            retry_after: retry_after(resp).unwrap_or(30.0),
        },
        // A redirect: a sign-in proxy's login page, not the client API.
        300..=399 => Error::InvalidResponse,
        s => Error::Http(s),
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    use crate::http::{json, FakeTransport, NetError};
    use std::sync::Mutex;

    struct Tok {
        current: Mutex<String>,
        refreshes: Mutex<u32>,
        fail_refresh: bool,
        rejected: Mutex<Vec<String>>,
    }

    impl TokenProvider for Tok {
        fn access_token(&self) -> Result<String, Error> {
            Ok(self.current.lock().unwrap().clone())
        }
        fn refresh_after_401(&self) -> Result<String, Error> {
            *self.refreshes.lock().unwrap() += 1;
            if self.fail_refresh {
                return Err(Error::SignInRequired);
            }
            *self.current.lock().unwrap() = "fresh".into();
            Ok("fresh".into())
        }
        fn rejected(&self, token: &str) {
            self.rejected.lock().unwrap().push(token.into());
        }
    }

    fn tok(fail_refresh: bool) -> Arc<Tok> {
        Arc::new(Tok {
            current: Mutex::new("old".into()),
            refreshes: Mutex::new(0),
            fail_refresh,
            rejected: Mutex::new(vec![]),
        })
    }

    #[test]
    fn pending_sends_since_wait_and_bearer_and_reads_retry_after() {
        let t = FakeTransport::new(|_| {
            Ok(Response {
                status: 200,
                headers: vec![("retry-after".into(), "5".into())],
                body: br#"{"version": 3, "requests": []}"#.to_vec(),
            })
        });
        let api = ApiClient::new("https://b.example:8800/", tok(false), t.clone());
        let page = api.pending(Some(2), 25).unwrap();
        assert_eq!(page.version, 3);
        assert_eq!(page.retry_after, Some(5.0));
        let req = &t.requests()[0];
        assert_eq!(
            req.url,
            "https://b.example:8800/v1/approver/pending?since=2&wait=25&api=5"
        );
        assert_eq!(req.header_value("authorization"), Some("Bearer old"));
        assert_eq!(req.timeout, Duration::from_secs(40));
    }

    #[test]
    fn a_401_refreshes_once_and_retries() {
        let t = FakeTransport::new(|r| {
            if r.header_value("Authorization") == Some("Bearer old") {
                json(401, "")
            } else {
                json(200, r#"{"version": 1, "requests": []}"#)
            }
        });
        let tokens = tok(false);
        let api = ApiClient::new("https://b", tokens.clone(), t.clone());
        api.pending(None, 0).unwrap();
        assert_eq!(*tokens.refreshes.lock().unwrap(), 1);
        assert_eq!(t.requests().len(), 2);
    }

    #[test]
    fn a_second_401_means_sign_in_again() {
        let t = FakeTransport::new(|_| json(401, ""));
        let tokens = tok(false);
        let api = ApiClient::new("https://b", tokens.clone(), t);
        assert_eq!(api.pending(None, 0), Err(Error::SignInRequired));
        // The refreshed token was refused too: the session is forgotten.
        assert_eq!(*tokens.rejected.lock().unwrap(), vec!["fresh".to_string()]);
    }

    #[test]
    fn a_refused_refresh_is_sign_in_required() {
        let t = FakeTransport::new(|_| json(401, ""));
        let api = ApiClient::new("https://b", tok(true), t);
        assert_eq!(
            api.decide("r", Decision::Deny, "pc", None, None),
            Err(Error::SignInRequired)
        );
    }

    #[test]
    fn statuses_map_to_errors() {
        for (status, want) in [
            (429, Error::RateLimited { retry_after: 60.0 }),
            (503, Error::Unavailable { retry_after: 30.0 }),
            (302, Error::InvalidResponse),
            (500, Error::Http(500)),
        ] {
            let t = FakeTransport::new(move |_| json(status, ""));
            let api = ApiClient::new("https://b", tok(false), t);
            assert_eq!(api.pending(None, 0), Err(want));
        }
        let t = FakeTransport::new(|_| Err(NetError));
        assert_eq!(
            ApiClient::new("https://b", tok(false), t).pending(None, 0),
            Err(Error::Network)
        );
        let t = FakeTransport::new(|_| json(200, "<html>"));
        assert_eq!(
            ApiClient::new("https://b", tok(false), t).pending(None, 0),
            Err(Error::InvalidResponse)
        );
    }

    #[test]
    fn revoke_grant_posts_the_id_and_maps_404_to_not_active() {
        for (status, want) in [
            (200, Ok(true)),
            (404, Ok(false)),
            (500, Err(Error::Http(500))),
        ] {
            let t = FakeTransport::new(move |_| json(status, "{}"));
            let api = ApiClient::new("https://b", tok(false), t.clone());
            assert_eq!(api.revoke_grant("ab12cd34"), want);
            let req = &t.requests()[0];
            assert_eq!(req.url, "https://b/v1/approver/grants/revoke");
            assert_eq!(req.method, "POST");
            let body: serde_json::Value =
                serde_json::from_slice(req.body.as_deref().unwrap()).unwrap();
            assert_eq!(body, serde_json::json!({"id": "ab12cd34"}));
        }
    }

    #[test]
    fn decide_maps_settled_statuses() {
        for (status, want) in [
            (200, DecideResult::Ok),
            (410, DecideResult::AlreadyDecided),
            (404, DecideResult::NotFound),
            (400, DecideResult::Refused),
            (409, DecideResult::Changed),
        ] {
            let t = FakeTransport::new(move |_| json(status, "{}"));
            let api = ApiClient::new("https://b", tok(false), t);
            assert_eq!(
                api.decide("r", Decision::Approve, "pc", None, None),
                Ok(want)
            );
        }
    }

    #[test]
    fn decide_bodies() {
        use crate::models::GrantKind;
        let v = decide_body(
            "r1",
            Decision::Grant(GrantKind::Risk, 60),
            "my-pc",
            None,
            None,
        );
        assert_eq!(
            v,
            serde_json::json!({"id": "r1", "decision": "approve", "grant_minutes": 60, "grant_kind": "risk",
                               "device": "my-pc"})
        );
        let v = decide_body(
            "r1",
            Decision::Grant(GrantKind::Any, 15),
            "my-pc",
            None,
            None,
        );
        assert_eq!(
            v,
            serde_json::json!({"id": "r1", "decision": "approve", "grant_minutes": 15, "grant_kind": "any",
                               "device": "my-pc"})
        );
        let v = decide_body(
            "r1",
            Decision::Always(GrantKind::Any),
            "bad device!",
            None,
            None,
        );
        assert_eq!(
            v,
            serde_json::json!({"id": "r1", "decision": "approve", "always": true, "grant_kind": "any"})
        );
        let v = decide_body("r1", Decision::Always(GrantKind::Risk), "", None, None);
        assert_eq!(
            v,
            serde_json::json!({"id": "r1", "decision": "approve", "always": true, "grant_kind": "risk"})
        );
        let rv = Reviewed {
            digest: "d1".into(),
            confirmed: true,
        };
        let v = decide_body("r1", Decision::Approve, "", Some(&rv), None);
        assert_eq!(
            v,
            serde_json::json!({"id": "r1", "decision": "approve", "reviewed": "d1", "confirmed": true})
        );
        let v = decide_body("r1", Decision::Deny, "", Some(&rv), None);
        assert_eq!(v, serde_json::json!({"id": "r1", "decision": "deny"}));
        let ch: serde_json::Map<String, serde_json::Value> =
            serde_json::from_value(serde_json::json!({"apply": [1]})).unwrap();
        assert_eq!(
            decide_body("r1", Decision::Approve, "", None, Some(&ch)),
            serde_json::json!({"id": "r1", "decision": "approve", "choices": {"apply": [1]}})
        );
        for d in [
            Decision::Deny,
            Decision::Grant(GrantKind::Risk, 15),
            Decision::Always(GrantKind::Risk),
        ] {
            assert!(decide_body("r1", d, "", None, Some(&ch))
                .get("choices")
                .is_none());
        }
        let v = decide_body("r1", Decision::Deny, "x", None, None);
        assert_eq!(
            v,
            serde_json::json!({"id": "r1", "decision": "deny", "device": "x"})
        );
    }

    #[test]
    fn presence_body_and_config() {
        let t = FakeTransport::new(|r| {
            if r.url.ends_with("/config") {
                json(
                    200,
                    r#"{"issuer": "https://idp/", "client_id": "c", "scopes": ["openid"], "api_version": 1}"#,
                )
            } else {
                json(204, "")
            }
        });
        let cfg = ApiClient::fetch_config("https://b/", t.as_ref()).unwrap();
        assert_eq!(cfg.client_id, "c");
        assert_eq!(t.requests()[0].header_value("Authorization"), None);
        let api = ApiClient::new("https://b", tok(false), t.clone());
        api.presence(true, "pc").unwrap();
        let body: serde_json::Value =
            serde_json::from_slice(t.requests()[1].body.as_ref().unwrap()).unwrap();
        assert_eq!(body, serde_json::json!({"active": true, "device": "pc"}));
    }

    #[test]
    fn pending_names_the_device_and_displayed_sends_the_ack() {
        let t = FakeTransport::new(|r| {
            if r.url.ends_with("/displayed") {
                json(200, r#"{"ok": true, "held": true}"#)
            } else {
                json(200, r#"{"version": 1, "requests": []}"#)
            }
        });
        let api = ApiClient::new("https://b", tok(false), t.clone()).with_device("my-pc");
        api.pending(None, 0).unwrap();
        assert_eq!(
            t.requests()[0].url,
            "https://b/v1/approver/pending?wait=0&api=5&device=my-pc"
        );
        assert!(api.displayed("r1", "my-pc", Alert::BreaksFocus).unwrap());
        let req = &t.requests()[1];
        assert_eq!(req.url, "https://b/v1/approver/displayed");
        assert_eq!(req.header_value("authorization"), Some("Bearer old"));
        let body: serde_json::Value = serde_json::from_slice(req.body.as_ref().unwrap()).unwrap();
        assert_eq!(
            body,
            serde_json::json!({"id": "r1", "device": "my-pc", "alert": "breaks_focus"})
        );
        // no valid label: nothing is sent, and the long poll names no device
        assert!(!api.displayed("r1", "bad label!", Alert::Shown).unwrap());
        assert_eq!(t.requests().len(), 2);
        let plain = ApiClient::new("https://b", tok(false), t.clone()).with_device("bad label!");
        plain.pending(None, 0).unwrap();
        assert!(t.requests()[2].url.ends_with("/pending?wait=0&api=5"));
        assert_eq!(Alert::Silenced.as_str(), "silenced");
        assert_eq!(Alert::Unknown.as_str(), "unknown");
        assert_eq!(Alert::Shown.as_str(), "shown");
    }

    /// The app's wiring after posting a banner (`presence::ack_posted`): the alert worked out at post time goes to
    /// the broker, and any failure means "not held" rather than an error.
    #[test]
    fn ack_posted_sends_the_alert_and_swallows_failures() {
        let t = FakeTransport::new(|r| {
            let body: serde_json::Value = serde_json::from_slice(r.body.as_ref().unwrap()).unwrap();
            match body["id"].as_str() {
                Some("held") => json(200, r#"{"ok": true, "held": true}"#),
                Some("down") => json(503, r#"{"error": "unavailable"}"#),
                _ => json(200, r#"{"ok": true, "held": false}"#),
            }
        });
        let api = ApiClient::new("https://b", tok(false), t.clone());
        let alert = crate::presence::linux_alert(true, true, false);
        assert!(crate::presence::ack_posted(&api, "held", "pc", alert));
        assert!(!crate::presence::ack_posted(
            &api,
            "other",
            "pc",
            Alert::Silenced
        ));
        assert!(!crate::presence::ack_posted(
            &api,
            "down",
            "pc",
            Alert::Shown
        ));
        assert!(!crate::presence::ack_posted(
            &api,
            "held",
            "bad label!",
            Alert::Shown
        ));
        let alerts: Vec<String> = t
            .requests()
            .iter()
            .map(|r| {
                let v: serde_json::Value =
                    serde_json::from_slice(r.body.as_ref().unwrap()).unwrap();
                v["alert"].as_str().unwrap().to_string()
            })
            .collect();
        assert_eq!(alerts, ["shown", "silenced", "shown"]); // no request for the bad label
    }

    #[test]
    fn endpoint_ignores_a_query_or_fragment_on_the_base() {
        for base in [
            "https://b.example/?view=all",
            "https://b.example/#top",
            "https://b.example?",
        ] {
            assert_eq!(
                endpoint(base, "/v1/approver/config", &[]),
                "https://b.example/v1/approver/config",
                "{base}"
            );
        }
        assert_eq!(
            endpoint(
                "https://b.example/asb/",
                "/approver/link",
                &[("state", "s".into())]
            ),
            "https://b.example/asb/approver/link?state=s"
        );
    }

    #[test]
    fn device_labels() {
        assert!(is_valid_device("a-b_c.d:e"));
        assert!(!is_valid_device(""));
        assert!(!is_valid_device("a b"));
        assert!(!is_valid_device(&"a".repeat(65)));
    }
}
