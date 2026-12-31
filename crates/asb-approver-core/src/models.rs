//! The broker's approver API, as `secret_broker/approver_api.py` emits it (snake_case JSON).

use std::collections::BTreeMap;

use serde::{Deserialize, Serialize};
use serde_json::Value;

/// `GET /v1/approver/config`: `{"issuer", "client_id", "scopes", "api_version", "web_url"}`.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct ApproverConfig {
    pub issuer: String,
    pub client_id: String,
    pub scopes: Vec<String>,
    pub api_version: i64,
    /// The approval site's address (`approve_base_url`), for "Open broker". Brokers before 0.8.2 leave it out.
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub web_url: Option<String>,
}

/// What a lasting approval (timed or Always) covers (API level 4): `Risk`, requests like this one up to this
/// request's rating (on a root command: root commands from that machine; on a remote command or SSH login: that
/// server as that account), or `Any`, everything with the credential.
#[derive(Debug, Clone, Copy, PartialEq, Eq, Hash, PartialOrd, Ord)]
pub enum GrantKind {
    Risk,
    Any,
}

impl GrantKind {
    /// Narrowest first.
    pub const ALL: [GrantKind; 2] = [GrantKind::Risk, GrantKind::Any];

    pub fn as_str(&self) -> &'static str {
        match self {
            GrantKind::Risk => "risk",
            GrantKind::Any => "any",
        }
    }

    /// Everything with the credential, at any rating: never a one-tap choice, and always asked about first.
    pub fn asks_first(&self) -> bool {
        matches!(self, GrantKind::Any)
    }

    pub fn parse(s: &str) -> Option<GrantKind> {
        GrantKind::ALL.into_iter().find(|k| k.as_str() == s)
    }
}

/// A decision the app may offer and send. On the wire (a request's `actions` and `banner_actions`) these are
/// the action ids `approve`, `deny`, `grant:<kind>:<minutes>` and `always:<kind>` (API level 4).
#[derive(Debug, Clone, Copy, PartialEq, Eq, Hash)]
pub enum Decision {
    Approve,
    Deny,
    /// A timed grant: its kind and minutes.
    Grant(GrantKind, u32),
    /// An Always rule of that kind.
    Always(GrantKind),
}

fn minutes(s: &str) -> Option<u32> {
    if s.is_empty() || !s.bytes().all(|b| b.is_ascii_digit()) {
        return None;
    }
    let m: u32 = s.parse().ok()?;
    (m > 0).then_some(m)
}

impl Decision {
    /// Parses an action id; `None` for anything this version does not know.
    pub fn from_action_id(id: &str) -> Option<Decision> {
        match id {
            "approve" => Some(Decision::Approve),
            "deny" => Some(Decision::Deny),
            _ => {
                if let Some(kind) = id.strip_prefix("always:") {
                    return Some(Decision::Always(GrantKind::parse(kind)?));
                }
                let (kind, m) = id.strip_prefix("grant:")?.split_once(':')?;
                Some(Decision::Grant(GrantKind::parse(kind)?, minutes(m)?))
            }
        }
    }

    /// The wire action id.
    pub fn action_id(&self) -> String {
        match self {
            Decision::Approve => "approve".into(),
            Decision::Deny => "deny".into(),
            Decision::Grant(k, m) => format!("grant:{}:{m}", k.as_str()),
            Decision::Always(k) => format!("always:{}", k.as_str()),
        }
    }

    /// A timed approval of the `risk` kind: the only one a single tap (a banner's "Allow for N min", the default
    /// grant) may send.
    pub fn is_quick_grant(&self) -> bool {
        matches!(self, Decision::Grant(GrantKind::Risk, _))
    }
}

/// The broker's quick prompt for a request (API level 4, `quick`): the one set of buttons every quick place shows.
/// `primary` is the main button (`None`: Deny and More options only); `deny` is Deny's label (`None`: the action
/// policy turned Deny off); `more` opens the window.
#[derive(Debug, Clone, PartialEq, Eq, Deserialize)]
pub struct Quick {
    #[serde(default)]
    pub primary: Option<QuickPrimary>,
    #[serde(default)]
    pub deny: Option<String>,
    #[serde(default = "more_options")]
    pub more: String,
}

fn more_options() -> String {
    "More options".into()
}

impl Quick {
    /// No main button and no Deny: what an unreadable quick prompt is (it fails closed; More options still opens
    /// the request).
    pub fn none() -> Quick {
        Quick {
            primary: None,
            deny: None,
            more: more_options(),
        }
    }
}

/// The quick prompt's main button: `action` is `approve`, `grant:risk:<minutes>` or `enter` (open the page to type
/// a value). For a kind with a review, `reviewed` is the digest the tap answers, and `confirm` the review's
/// question (the tap is its yes, so it is shown with the button).
#[derive(Debug, Clone, PartialEq, Eq, Deserialize)]
pub struct QuickPrimary {
    pub action: String,
    #[serde(default)]
    pub label: String,
    #[serde(default)]
    pub reviewed: Option<String>,
    #[serde(default)]
    pub confirm: Option<String>,
}

/// `POST /v1/approver/decide` outcome. Other statuses are errors.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum DecideResult {
    /// 200.
    Ok,
    /// 410: decided elsewhere (phone, dashboard) or expired.
    AlreadyDecided,
    /// 404: unknown id.
    NotFound,
    /// 400: malformed, or an action that request does not offer.
    Refused,
    /// 409: the request's review changed (or it can no longer be approved here) since the app showed it.
    Changed,
}

/// What the app must show before it may approve a request the notifications cannot decide (API level 2): the
/// exact text the approval page shows, plain text with every hidden character as `<U+XXXX>`. An approval echoes
/// `digest`; when `confirm` is set the app asks that question first.
#[derive(Debug, Clone, PartialEq, Eq, Deserialize)]
pub struct Review {
    pub text: String,
    #[serde(default = "approve_label")]
    pub approve_label: String,
    #[serde(default)]
    pub confirm: Option<String>,
    pub digest: String,
}

fn approve_label() -> String {
    "Approve".into()
}

/// The review an approval was made after: sent with the decision.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct Reviewed {
    pub digest: String,
    /// The app asked the review's `confirm` question and the user said yes.
    pub confirmed: bool,
}

#[derive(Debug, Clone, PartialEq, Eq, Default, Deserialize)]
pub struct Client {
    #[serde(default)]
    pub name: Option<String>,
    #[serde(default)]
    pub id: Option<String>,
}

#[derive(Debug, Clone, PartialEq, Eq, Default, Deserialize)]
pub struct Risk {
    #[serde(default)]
    pub level: Option<String>,
    #[serde(default)]
    pub reasons: Vec<String>,
}

/// One pending request as `request_view` builds it. Every text field is attacker-influenced: the broker
/// strips control characters and caps lengths, and the app shows it as plain text only (never markup).
#[derive(Debug, Clone, PartialEq)]
pub struct PendingRequest {
    pub id: String,
    pub mode: String,
    /// Unix seconds.
    pub created: f64,
    /// Unix seconds.
    pub expires: f64,
    pub credentials: Vec<String>,
    pub client: Client,
    pub summary: Option<String>,
    /// `"model"`, `"deterministic"` or `None`.
    pub summary_source: Option<String>,
    pub risk: Option<Risk>,
    /// What the dashboard shows: method and URL, host, or argv.
    pub target: Option<String>,
    /// The masked request-details view, free-form.
    pub details: Option<Value>,
    /// True once a human is really being asked (the moment to post a banner).
    pub notified: bool,
    /// The actions the banner offers (unknown ids are dropped).
    pub banner_actions: Vec<Decision>,
    /// The decisions the app may offer, in the broker's order (unknown ids are dropped).
    pub actions: Vec<Decision>,
    pub browser_url: Option<String>,
    /// For a session offering Always: what the stored rule lets later sessions open (plain text).
    pub always_scope: Option<String>,
    /// API level 2: what to show before Approve (requests only a page could decide before).
    pub review: Option<Review>,
    /// API level 2: why this request cannot be approved in the app right now (plain text), if it cannot.
    pub hold: Option<String>,
    /// API level 2: the approval page where the human types a value (a credential request); the app opens it.
    pub entry_url: Option<String>,
    /// API level 3: what each offered grant kind covers, in the broker's (and the approval card's) words.
    pub grant_labels: BTreeMap<String, String>,
    /// API level 3: the question to ask before a grant of that kind (`any`), plain text.
    pub grant_confirm: BTreeMap<String, String>,
    /// API level 4: what an Always of each offered kind covers, in the broker's words.
    pub always_labels: BTreeMap<String, String>,
    /// API level 4: the question to ask before an Always of that kind.
    pub always_confirm: BTreeMap<String, String>,
    /// API level 4: the quick prompt (`None` only from an older broker that sends none).
    pub quick: Option<Quick>,
    /// API level 5: the page's other choices for the window (`None` from an older broker, or unreadable: Approve is
    /// then the page's most literal choice).
    pub choices: Option<crate::choices::PageChoices>,
    /// API level 3 (design v2): the four facts an approver decides on; `None` from an older broker.
    pub prompt: Option<Prompt>,
    /// API level 3: the approver's last "Allow for" duration (or the broker's default).
    pub default_minutes: Option<u32>,
    /// API level 3: what the main "Allow for N min" choice sends, when the request offers a timed approval: only
    /// ever a `risk` grant, and one of `actions`.
    pub default_grant: Option<Decision>,
}

/// The four facts (design v2). Plain text, attacker-influenced like every other field.
#[derive(Debug, Clone, PartialEq, Eq, Default, Deserialize)]
pub struct Prompt {
    #[serde(default)]
    pub credential: String,
    /// What the agent is trying to do: model-written when `ai`, else built from the request.
    #[serde(default)]
    pub description: String,
    /// The same, cut for a banner or a collapsed row.
    #[serde(default)]
    pub short: String,
    /// The description was written by a model from agent-influenced text: label it, never trust it.
    #[serde(default)]
    pub ai: bool,
    /// "low", "medium", "high", or `None` (not rated yet, or a plan).
    #[serde(default)]
    pub risk: Option<String>,
    /// The machine asking: the client, and the machine list's name for its address when that differs.
    #[serde(default)]
    pub machine: String,
}

impl PendingRequest {
    /// The review an approval of this request is sent with (`None` for a deny or a request without one).
    pub fn reviewed_for(&self, d: Decision, confirmed: bool) -> Option<Reviewed> {
        if d == Decision::Deny {
            return None;
        }
        self.review.as_ref().map(|r| Reviewed {
            digest: r.digest.clone(),
            confirmed: confirmed && r.confirm.is_some(),
        })
    }
}

#[derive(Deserialize)]
struct RawRequest {
    id: String,
    mode: String,
    created: f64,
    expires: f64,
    #[serde(default)]
    credentials: Option<Vec<String>>,
    #[serde(default)]
    client: Option<Client>,
    #[serde(default)]
    summary: Option<String>,
    #[serde(default)]
    summary_source: Option<String>,
    #[serde(default)]
    risk: Option<Risk>,
    #[serde(default)]
    target: Option<String>,
    #[serde(default)]
    details: Option<Value>,
    #[serde(default)]
    notified: Option<bool>,
    #[serde(default)]
    banner_actions: Option<Vec<String>>,
    #[serde(default)]
    actions: Option<Vec<String>>,
    #[serde(default)]
    browser_url: Option<String>,
    #[serde(default)]
    always_scope: Option<String>,
    #[serde(default)]
    review: Option<Review>,
    #[serde(default)]
    hold: Option<String>,
    #[serde(default)]
    entry_url: Option<String>,
    #[serde(default)]
    grant_labels: Option<BTreeMap<String, String>>,
    #[serde(default)]
    grant_confirm: Option<BTreeMap<String, String>>,
    #[serde(default)]
    always_labels: Option<BTreeMap<String, String>>,
    #[serde(default)]
    always_confirm: Option<BTreeMap<String, String>>,
    /// Present (even null) from a level-4 broker: `Some(Value::Null)` then, `None` when absent.
    #[serde(default, deserialize_with = "present")]
    quick: Option<Value>,
    #[serde(default)]
    choices: Option<Value>,
    // Lossy: a malformed value is no value, never a failure of the whole page.
    #[serde(default)]
    prompt: Option<Value>,
    #[serde(default)]
    default_minutes: Option<Value>,
    #[serde(default)]
    default_grant: Option<Value>,
}

/// A field that is present, even as null, is `Some` (serde's default makes null and absent both `None`).
fn present<'de, D: serde::Deserializer<'de>>(d: D) -> Result<Option<Value>, D::Error> {
    Value::deserialize(d).map(Some)
}

fn lossy(ids: Option<Vec<String>>) -> Vec<Decision> {
    // An action id a newer broker adds is skipped, not a decoding failure.
    ids.unwrap_or_default()
        .iter()
        .filter_map(|s| Decision::from_action_id(s))
        .collect()
}

impl<'de> Deserialize<'de> for PendingRequest {
    fn deserialize<D: serde::Deserializer<'de>>(d: D) -> Result<Self, D::Error> {
        let r = RawRequest::deserialize(d)?;
        let actions = lossy(r.actions);
        let default_grant = r
            .default_grant
            .as_ref()
            .and_then(Value::as_str)
            .and_then(Decision::from_action_id)
            .filter(|g| g.is_quick_grant() && actions.contains(g));
        Ok(PendingRequest {
            id: r.id,
            mode: r.mode,
            created: r.created,
            expires: r.expires,
            credentials: r.credentials.unwrap_or_default(),
            client: r.client.unwrap_or_default(),
            summary: r.summary,
            summary_source: r.summary_source,
            risk: r.risk,
            target: r.target,
            details: r.details.filter(|v| !v.is_null()),
            notified: r.notified.unwrap_or(false),
            banner_actions: lossy(r.banner_actions),
            actions,
            browser_url: r.browser_url,
            always_scope: r.always_scope,
            review: r.review,
            hold: r.hold,
            entry_url: r.entry_url,
            grant_labels: r.grant_labels.unwrap_or_default(),
            grant_confirm: r.grant_confirm.unwrap_or_default(),
            always_labels: r.always_labels.unwrap_or_default(),
            always_confirm: r.always_confirm.unwrap_or_default(),
            // a quick prompt this version cannot read (or null) has no main button: it fails closed
            quick: r
                .quick
                .map(|v| serde_json::from_value(v).unwrap_or_else(|_| Quick::none())),
            choices: r.choices.and_then(|v| serde_json::from_value(v).ok()),
            prompt: r.prompt.and_then(|v| serde_json::from_value(v).ok()),
            default_minutes: r
                .default_minutes
                .as_ref()
                .and_then(Value::as_u64)
                .and_then(|m| u32::try_from(m).ok())
                .filter(|m| *m > 0),
            default_grant,
        })
    }
}

impl PendingRequest {
    /// A request for tests and previews.
    pub fn sample(id: &str) -> PendingRequest {
        PendingRequest {
            id: id.into(),
            mode: "http".into(),
            created: 0.0,
            expires: 0.0,
            credentials: vec!["github".into()],
            client: Client {
                name: Some("agent".into()),
                id: None,
            },
            summary: None,
            summary_source: None,
            risk: None,
            target: None,
            details: None,
            notified: true,
            banner_actions: vec![Decision::Approve, Decision::Deny],
            actions: vec![Decision::Approve, Decision::Deny],
            browser_url: None,
            always_scope: None,
            review: None,
            hold: None,
            entry_url: None,
            grant_labels: BTreeMap::new(),
            grant_confirm: BTreeMap::new(),
            always_labels: BTreeMap::new(),
            always_confirm: BTreeMap::new(),
            quick: None,
            choices: None,
            prompt: None,
            default_minutes: None,
            default_grant: None,
        }
    }
}

/// YOLO mode as the broker reports it (`"yolo"` on the pending page; absent or null when it is off). While it is on
/// the broker approves every request without asking. The app can only turn it off (`Api::yolo_off`).
#[derive(Debug, Clone, PartialEq, Deserialize)]
pub struct Yolo {
    /// When it ends by itself (Unix seconds).
    pub until: i64,
    /// Seconds left when the page was sent.
    #[serde(default)]
    pub remaining_s: i64,
}

/// An active timed approval (`"grants"` on the pending page, API version 5): an "Allow for N min" of any kind, a root
/// grant or a host grant. The app lists it with what it covers and when it ends, and can revoke it
/// (`Api::revoke_grant`). Every string is the broker's plain text.
#[derive(Debug, Clone, PartialEq, Deserialize)]
pub struct ActiveGrant {
    pub id: String,
    /// `exact`, `ceiling`, `any`, `root`, `host`, or a kind a newer broker adds.
    #[serde(default)]
    pub kind: String,
    /// What it approves without asking, in the Policies page's words.
    pub covers: String,
    #[serde(default)]
    pub credentials: Vec<String>,
    /// The client it is for (`*`: any client), and its name.
    #[serde(default)]
    pub client: String,
    #[serde(default)]
    pub client_name: String,
    #[serde(default)]
    pub minutes: i64,
    /// When it ends (Unix seconds).
    pub until: i64,
}

fn lossy_grants<'de, D: serde::Deserializer<'de>>(d: D) -> Result<Vec<ActiveGrant>, D::Error> {
    // A malformed entry (or a null list from a broker that has none) is skipped, not a decoding failure.
    let v: Option<Vec<Value>> = Option::deserialize(d)?;
    Ok(v.unwrap_or_default()
        .into_iter()
        .filter_map(|g| serde_json::from_value(g).ok())
        .collect())
}

/// `GET /v1/approver/pending`: `{"version": n, "requests": [...], "yolo": {...}|null, "grants": [...]}`, oldest
/// first.
#[derive(Debug, Clone, PartialEq, Deserialize)]
pub struct PendingPage {
    pub version: i64,
    pub requests: Vec<PendingRequest>,
    /// Requests this app was notified of that settled lately, with how they ended (`expired`, `approved`,
    /// `denied`, ...): a banner whose row left the list says so instead of vanishing. Older brokers omit it.
    #[serde(default)]
    pub settled: Vec<SettledRequest>,
    /// YOLO mode, when it is on (an older broker never sends it).
    #[serde(default)]
    pub yolo: Option<Yolo>,
    /// Every active timed approval, soonest to end first (API version 5; an older broker never sends it).
    #[serde(default, deserialize_with = "lossy_grants")]
    pub grants: Vec<ActiveGrant>,
    /// The response's `Retry-After` (seconds), when the broker asked the app to pause before polling again
    /// (the long-poll waiter cap). Not part of the JSON body.
    #[serde(skip)]
    pub retry_after: Option<f64>,
}

/// One entry of `PendingPage::settled`.
#[derive(Debug, Clone, PartialEq, Deserialize)]
pub struct SettledRequest {
    pub id: String,
    pub status: String,
}

/// The OIDC tokens the app holds (stored as this JSON in the Secret Service item, like the Mac's Keychain item).
#[derive(Debug, Clone, PartialEq, Serialize, Deserialize)]
pub struct Tokens {
    pub access_token: String,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub refresh_token: Option<String>,
    /// When the access token expires, Unix seconds (from `expires_in`), if the provider said.
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub expires_at: Option<f64>,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub id_token: Option<String>,
}

/// The provider endpoints the app uses, from `<issuer>/.well-known/openid-configuration`.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct OidcEndpoints {
    pub authorization_endpoint: String,
    pub token_endpoint: String,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub end_session_endpoint: Option<String>,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub revocation_endpoint: Option<String>,
}

#[cfg(test)]
mod tests {
    use super::*;

    /// Design v2: the four facts and the default grant. A default the request does not offer, an `any` grant, or a
    /// malformed value is no default; a malformed `prompt` is no prompt, not a failure of the page.
    #[test]
    fn prompt_facts_and_default_grant_decode_lossily() {
        let row = |prompt: Value, grant: Value, minutes: Value| {
            serde_json::from_value::<PendingRequest>(serde_json::json!({
                "id": "r", "mode": "http", "created": 0.0, "expires": 1.0,
                "actions": ["deny", "approve", "grant:risk:30", "grant:any:30", "always:risk"],
                "prompt": prompt, "default_grant": grant, "default_minutes": minutes,
            }))
            .unwrap()
        };
        let r = row(
            serde_json::json!({"credential": "gh", "description": "Lists PRs.", "short": "Lists PRs.",
                               "ai": true, "risk": "low", "machine": "laptop (agent-box)"}),
            "grant:risk:30".into(),
            30.into(),
        );
        let p = r.prompt.clone().unwrap();
        assert_eq!(
            (p.credential.as_str(), p.ai, p.machine.as_str()),
            ("gh", true, "laptop (agent-box)")
        );
        assert_eq!(r.default_minutes, Some(30));
        assert_eq!(r.default_grant, Some(Decision::Grant(GrantKind::Risk, 30)));
        for bad in [
            "grant:any:30",
            "grant:risk:60",
            "always:risk",
            "approve",
            "grant:30",
        ] {
            assert_eq!(
                row(Value::Null, bad.into(), Value::Null).default_grant,
                None,
                "{bad}"
            );
        }
        let junk = row("not an object".into(), 5.into(), "x".into());
        assert_eq!(
            (junk.prompt, junk.default_grant, junk.default_minutes),
            (None, None, None)
        );
    }

    #[test]
    fn decision_ids_round_trip() {
        for id in [
            "approve",
            "deny",
            "always:risk",
            "always:any",
            "grant:risk:15",
            "grant:risk:1440",
            "grant:any:5",
        ] {
            assert_eq!(Decision::from_action_id(id).unwrap().action_id(), id);
        }
        for bad in [
            "",
            "grant:",
            "grant:0",
            "grant:-5",
            "grant:1.5",
            "grant:+5",
            "grant: 5",
            "grant:all:15",
            "grant:any:",
            "grant:any:0",
            "grant::15",
            "grant:any:15:x",
            "grant:15",
            "grant:exact:15",
            "grant:ceiling:60",
            "always",
            "always_script",
            "always:",
            "always:exact",
            "Approve",
            "nope",
        ] {
            assert_eq!(Decision::from_action_id(bad), None, "{bad}");
        }
    }

    #[test]
    fn decodes_a_full_request_and_drops_unknown_actions() {
        let json = r#"{"version": 7, "requests": [{
            "id": "r1", "mode": "http", "created": 1700000000.5, "expires": 1700000300,
            "credentials": ["github"], "client": {"name": "laptop", "id": "c1"},
            "summary": "**bold**", "summary_source": "model",
            "risk": {"level": "low", "reasons": ["read only"]}, "target": "GET https://api.github.com/user",
            "details": {"headers_total": 3}, "notified": true,
            "banner_actions": ["approve", "deny", "future_thing"],
            "actions": ["deny", "approve", "grant:risk:60", "always:any", "always", "later"],
            "browser_url": "https://approve.example/r/r1", "always_scope": null
        }]}"#;
        let page: PendingPage = serde_json::from_str(json).unwrap();
        assert_eq!(page.version, 7);
        let r = &page.requests[0];
        assert_eq!(r.summary.as_deref(), Some("**bold**"));
        assert_eq!(r.banner_actions, vec![Decision::Approve, Decision::Deny]);
        assert_eq!(
            r.actions,
            vec![
                Decision::Deny,
                Decision::Approve,
                Decision::Grant(GrantKind::Risk, 60),
                Decision::Always(GrantKind::Any)
            ]
        );
        // free-form keys are kept as the broker sent them (the Swift decoder camel-cases them)
        assert_eq!(r.details.as_ref().unwrap()["headers_total"], 3);
        assert_eq!(r.risk.as_ref().unwrap().reasons, vec!["read only"]);
    }

    #[test]
    fn decodes_level_4_grant_options() {
        let json = r#"{"version": 3, "requests": [{
            "id": "r1", "mode": "http", "created": 1, "expires": 2,
            "actions": ["deny", "approve", "grant:risk:15", "grant:any:60", "grant:later:5", "always:risk"],
            "grant_labels": {"risk": "web calls with github rated medium or lower", "any": "anything with this credential: web calls"},
            "grant_confirm": {"any": "Approve anything with this credential for the chosen time?"},
            "always_labels": {"risk": "web calls with github rated medium or lower"},
            "always_confirm": {"risk": "Always approve web calls with github rated medium or lower?"}
        }]}"#;
        let page: PendingPage = serde_json::from_str(json).unwrap();
        let r = &page.requests[0];
        assert_eq!(
            r.actions,
            vec![
                Decision::Deny,
                Decision::Approve,
                Decision::Grant(GrantKind::Risk, 15),
                Decision::Grant(GrantKind::Any, 60),
                Decision::Always(GrantKind::Risk)
            ]
        );
        assert!(r.grant_labels["risk"].starts_with("web calls"));
        assert!(r.grant_confirm["any"].starts_with("Approve anything"));
        assert!(r.always_confirm["risk"].starts_with("Always approve"));
        assert_eq!(r.always_labels.len(), 1);
    }

    #[test]
    fn grants_are_read_lossily_and_empty_from_an_older_broker() {
        let page: PendingPage = serde_json::from_str(
            r#"{"version": 1, "requests": [], "grants": [
                {"id": "ab12cd34", "kind": "host", "covers": "every remote command on ryan@nas", "credentials": ["k"],
                 "client": "c-1", "client_name": "laptop", "minutes": 240, "until": 1900000000, "remaining_s": 5},
                {"id": 7}, "junk"]}"#,
        )
        .unwrap();
        assert_eq!(page.grants.len(), 1);
        assert_eq!(
            (
                page.grants[0].id.as_str(),
                page.grants[0].kind.as_str(),
                page.grants[0].until
            ),
            ("ab12cd34", "host", 1_900_000_000)
        );
        let old: PendingPage = serde_json::from_str(r#"{"version": 1, "requests": []}"#).unwrap();
        assert!(old.grants.is_empty());
        let null: PendingPage =
            serde_json::from_str(r#"{"version": 1, "requests": [], "grants": null}"#).unwrap();
        assert!(null.grants.is_empty());
    }

    #[test]
    fn yolo_is_read_when_present_and_none_otherwise() {
        let page: PendingPage = serde_json::from_str(
            r#"{"version": 1, "requests": [], "yolo": {"until": 1900000000, "remaining_s": 120}}"#,
        )
        .unwrap();
        assert_eq!(
            page.yolo,
            Some(Yolo {
                until: 1_900_000_000,
                remaining_s: 120
            })
        );
        let off: PendingPage =
            serde_json::from_str(r#"{"version": 1, "requests": [], "yolo": null}"#).unwrap();
        assert_eq!(off.yolo, None);
        let old: PendingPage = serde_json::from_str(r#"{"version": 1, "requests": []}"#).unwrap();
        assert_eq!(old.yolo, None);
    }

    #[test]
    fn decodes_a_minimal_request_with_defaults() {
        let json = r#"{"version": 1, "requests": [{"id": "x", "mode": "plan", "created": 1, "expires": 2}]}"#;
        let page: PendingPage = serde_json::from_str(json).unwrap();
        let r = &page.requests[0];
        assert!(r.credentials.is_empty() && r.actions.is_empty() && r.banner_actions.is_empty());
        assert!(!r.notified);
        assert_eq!(r.client, Client::default());
        assert_eq!(r.details, None);
    }

    #[test]
    fn decodes_a_review_hold_and_entry_url() {
        let json = r#"{"version": 2, "requests": [
            {"id": "s", "mode": "sudo", "created": 1, "expires": 2, "actions": ["deny", "approve"],
             "review": {"text": "Run as root on h:\n\nls /root", "approve_label": "Run as root",
                        "confirm": "Run this command as root on h?", "digest": "ab"},
             "hold": null, "entry_url": null},
            {"id": "e", "mode": "exec", "created": 1, "expires": 2, "actions": ["deny"],
             "review": null, "hold": "The host key is still being checked."},
            {"id": "c", "mode": "credential", "created": 1, "expires": 2, "actions": ["deny"],
             "entry_url": "https://approve.example/credential/c"}
        ]}"#;
        let page: PendingPage = serde_json::from_str(json).unwrap();
        let s = &page.requests[0];
        let rv = s.review.as_ref().unwrap();
        assert_eq!(rv.approve_label, "Run as root");
        assert_eq!(
            rv.confirm.as_deref(),
            Some("Run this command as root on h?")
        );
        assert_eq!(
            s.reviewed_for(Decision::Approve, true),
            Some(Reviewed {
                digest: "ab".into(),
                confirmed: true
            })
        );
        assert_eq!(s.reviewed_for(Decision::Deny, true), None);
        assert_eq!(page.requests[1].review, None);
        assert_eq!(
            page.requests[1].hold.as_deref(),
            Some("The host key is still being checked.")
        );
        assert_eq!(
            page.requests[2].entry_url.as_deref(),
            Some("https://approve.example/credential/c")
        );
        assert_eq!(
            PendingRequest::sample("x").reviewed_for(Decision::Approve, true),
            None
        );
    }

    /// The quick prompt (level 4): read as sent; present but unreadable (or null) is one with no main button, so
    /// it fails closed; absent (an older broker) is `None`.
    #[test]
    fn decodes_the_quick_prompt_failing_closed() {
        let row = |quick: Option<Value>| {
            let mut v = serde_json::json!({"id": "q", "mode": "sudo", "created": 1, "expires": 2,
                                           "actions": ["deny", "approve"]});
            if let Some(q) = quick {
                v["quick"] = q;
            }
            serde_json::from_value::<PendingRequest>(v).unwrap().quick
        };
        let q = row(Some(serde_json::json!({
            "primary": {"action": "approve", "label": "Approve", "reviewed": "d1", "confirm": "Run as root?"},
            "deny": "Deny", "more": "More options"})))
        .unwrap();
        let p = q.primary.unwrap();
        assert_eq!(
            (
                p.action.as_str(),
                p.reviewed.as_deref(),
                p.confirm.as_deref()
            ),
            ("approve", Some("d1"), Some("Run as root?"))
        );
        assert_eq!(q.deny.as_deref(), Some("Deny"));
        let no_deny = row(Some(serde_json::json!({"primary": null, "deny": null}))).unwrap();
        assert_eq!(
            (no_deny.primary, no_deny.deny, no_deny.more.as_str()),
            (None, None, "More options")
        );
        for bad in [
            serde_json::json!({"primary": "nonsense"}),
            serde_json::json!(7),
            Value::Null,
        ] {
            assert_eq!(row(Some(bad.clone())), Some(Quick::none()), "{bad}");
        }
        assert_eq!(row(None), None);
    }

    #[test]
    fn a_page_without_requests_does_not_decode() {
        assert!(serde_json::from_str::<PendingPage>(r#"{"version": 1}"#).is_err());
    }

    #[test]
    fn settled_is_optional() {
        let p: PendingPage = serde_json::from_str(r#"{"version": 1, "requests": []}"#).unwrap();
        assert!(p.settled.is_empty());
        let p: PendingPage = serde_json::from_str(
            r#"{"version": 1, "requests": [], "settled": [{"id": "a", "status": "expired"}]}"#,
        )
        .unwrap();
        assert_eq!(
            p.settled,
            vec![SettledRequest {
                id: "a".into(),
                status: "expired".into()
            }]
        );
    }
}
