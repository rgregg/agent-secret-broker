//! Everything the app says, and the small parsers behind the sign-in form. Strings from a request are
//! attacker-influenced: the UI shows them as plain text only, and banner text never includes the summary,
//! target or details.

use crate::error::Error;
use crate::models::{Decision, GrantKind, PendingRequest};
use serde_json::Value;

/// Shown on the sign-in screen (docs/reference.md, "Approver app API", Security).
pub const WARNING: &str = "Anything running as you on this computer can use this app to approve requests, and can \
read its sign-in token from your keyring (the Secret Service). Don't run agents on a computer where you approve.";

pub fn credential_line(r: &PendingRequest) -> String {
    if r.credentials.is_empty() {
        r.mode.clone()
    } else {
        r.credentials.join(", ")
    }
}

pub fn client_name(r: &PendingRequest) -> String {
    r.client
        .name
        .clone()
        .or_else(|| r.client.id.clone())
        .unwrap_or_else(|| "an unknown client".into())
}

/// The machine asking (the broker's machine-list words, design v2), else the client.
pub fn machine(r: &PendingRequest) -> String {
    r.prompt
        .as_ref()
        .map(|p| p.machine.clone())
        .filter(|m| !m.is_empty())
        .unwrap_or_else(|| client_name(r))
}

/// What the agent is trying to do: the broker's description (its short form when `short`), else the summary.
pub fn description(r: &PendingRequest, short: bool) -> Option<String> {
    if let Some(p) = &r.prompt {
        let t = if short && !p.short.is_empty() {
            &p.short
        } else {
            &p.description
        };
        if !t.is_empty() {
            return Some(t.clone());
        }
    }
    r.summary.clone().filter(|s| !s.is_empty())
}

/// Whether the description was written by a model (show it marked AI).
pub fn description_is_ai(r: &PendingRequest) -> bool {
    match &r.prompt {
        Some(p) => p.ai,
        None => r.summary_source.as_deref() == Some("model"),
    }
}

pub fn risk_word(level: Option<&str>) -> &'static str {
    match level.map(str::to_ascii_lowercase).as_deref() {
        Some("low") => "Low risk",
        Some("medium") => "Medium risk",
        Some("high") | Some("critical") => "High risk",
        _ => "Unrated",
    }
}

/// Banner title: the credential (design v2), else "Secret request [RISK]" from an older broker.
pub fn banner_title(r: &PendingRequest) -> String {
    if let Some(p) = r.prompt.as_ref().filter(|p| !p.credential.is_empty()) {
        return p.credential.clone();
    }
    match r
        .risk
        .as_ref()
        .and_then(|k| k.level.as_deref())
        .filter(|l| !l.is_empty())
    {
        Some(level) => format!("Secret request [{}]", level.to_uppercase()),
        None => "Secret request".into(),
    }
}

/// Banner body (design v2): "<Risk> risk · <machine>", then what the agent is trying to do ("AI: " first when a
/// model wrote it). From an older broker: "<credentials> from <client>". Never the target or details.
pub fn banner_body(r: &PendingRequest) -> String {
    match &r.prompt {
        Some(p) => {
            let head = format!("{} · {}", risk_word(p.risk.as_deref()), machine(r));
            match description(r, true) {
                Some(d) => format!("{head}\n{}{d}", if p.ai { "AI: " } else { "" }),
                None => head,
            }
        }
        None => format!("{} from {}", credential_line(r), client_name(r)),
    }
}

/// A banner button's label: "Allow 30 min" for the default grant, else Approve / Deny.
pub fn banner_label(d: Decision) -> String {
    match d {
        Decision::Grant(_, m) => format!("Allow {}", short_duration(m)),
        Decision::Approve => "Approve".into(),
        _ => "Deny".into(),
    }
}

/// "30 min", "1 hr", "2 d" (a chip or a banner button).
pub fn short_duration(minutes: u32) -> String {
    if minutes.is_multiple_of(1440) {
        format!("{} d", minutes / 1440)
    } else if minutes.is_multiple_of(60) {
        format!("{} hr", minutes / 60)
    } else {
        format!("{minutes} min")
    }
}

/// The banner's buttons: Approve (or, design v2, "Allow N min": the default grant) and Deny, only Deny, or none,
/// from the request's `banner_actions`. A grant needs the banner's Approve (`approve_max_risk` bounds both).
pub fn banner_buttons(r: &PendingRequest) -> Vec<Decision> {
    let a = &r.banner_actions;
    // A request with a review or a value to type is never approved from a banner (the broker never offers it).
    let approvable = r.review.is_none() && r.entry_url.is_none();
    if approvable && a.contains(&Decision::Approve) && a.contains(&Decision::Deny) {
        vec![r.default_grant.unwrap_or(Decision::Approve), Decision::Deny]
    } else if a.contains(&Decision::Deny) {
        vec![Decision::Deny]
    } else {
        vec![]
    }
}

/// A banner button that opens something instead of deciding.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum BannerLink {
    /// Open the app on the request: its review must be read before it can be approved.
    Review,
    /// Open the approval page where the value is typed (`entry_url`).
    EnterValue,
}

impl BannerLink {
    pub fn label(self) -> &'static str {
        match self {
            BannerLink::Review => "Review…",
            BannerLink::EnterValue => ENTER_VALUE,
        }
    }
}

/// The label of the button that opens a credential request's entry page.
/// Opens the broker's web page (`link::web_url`) in the browser: a button in the window, an item in the tray menu.
pub const OPEN_BROKER: &str = "Open broker";
/// The tray menu's title-case form.
pub const OPEN_BROKER_MENU: &str = "Open Broker";

/// YOLO mode (turned on on the approval site only): the line both apps show while the broker approves everything.
/// `until` is the local time it ends by itself, e.g. "14:05".
pub fn yolo_on(until: &str) -> String {
    format!("YOLO mode is ON until {until}: almost every request is approved without asking.")
}
/// The button that turns YOLO mode off (the apps can never turn it on).
pub const YOLO_OFF: &str = "Turn YOLO mode off";
/// The tray menu's title-case form.
pub const YOLO_OFF_MENU: &str = "Turn YOLO Mode Off";
/// The window's notice when the broker refused or could not be reached.
pub const YOLO_OFF_FAILED: &str =
    "Couldn't turn YOLO mode off. Turn it off on the broker's approval site (Settings).";

/// The heading of the list of active timed approvals (the broker's `grants`), each with a Revoke button.
pub const GRANTS_HEADING: &str = "Timed approvals";
/// The button that ends one early.
pub const GRANT_REVOKE: &str = "Revoke";
/// The window's notice when a revoke failed.
pub const GRANT_REVOKE_FAILED: &str =
    "Couldn't revoke that timed approval. Revoke it on the broker's approval site (the credential's Policies page).";

/// One timed approval's second line: its credentials, its client and when it ends (`until`: local time, "14:05").
pub fn grant_detail(credentials: &[String], client_name: &str, until: &str) -> String {
    let mut parts: Vec<String> = Vec::new();
    if !credentials.is_empty() {
        parts.push(credentials.join(", "));
    }
    if !client_name.is_empty() {
        parts.push(format!("client {client_name}"));
    }
    parts.push(format!("ends {until}"));
    parts.join(" · ")
}

/// Why "Open broker" is off: no broker yet, or one that doesn't say where its web page is (an older broker, signed
/// in at its client URL).
pub fn open_broker_hint(has_broker: bool) -> &'static str {
    if has_broker {
        "The broker didn't give its web address. Sign out, then sign in with the address you open in your browser."
    } else {
        "Sign in to open the broker from here."
    }
}

pub const ENTER_VALUE: &str = "Open to enter value";

/// The banner's opening button, shown before its decision buttons: Review for a request the app approves after
/// showing its review, Open to enter value for a credential request whose value is typed on the approval page.
pub fn banner_link(r: &PendingRequest) -> Option<BannerLink> {
    if r.entry_url.is_some() {
        Some(BannerLink::EnterValue)
    } else if r.review.is_some() && r.actions.contains(&Decision::Approve) {
        Some(BannerLink::Review)
    } else {
        None
    }
}

/// The text of the Approve button: the review's label (for example "Run as root"), else "Approve".
pub fn approve_label(r: &PendingRequest) -> String {
    r.review
        .as_ref()
        .map(|v| v.approve_label.clone())
        .filter(|l| !l.is_empty())
        .unwrap_or_else(|| "Approve".into())
}

/// One way to keep approving that a request offers: its kind (`None`: a level 1-2 "up to this rating"), what it
/// covers in the broker's words, the minutes offered (each kind its own: a host grant has longer ones) and, for
/// `any`, `host` and `root`, the question to ask first.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct GrantOption {
    pub kind: Option<GrantKind>,
    pub label: String,
    pub minutes: Vec<u32>,
    pub confirm: Option<String>,
}

/// The grant options of `r`, narrowest first, from its `actions` (and the level-3 `grant_labels` /
/// `grant_confirm`). A kind the broker gave no words for gets a plain fallback, and `any`, `host` and `root` always
/// ask first.
pub fn grant_options(r: &PendingRequest) -> Vec<GrantOption> {
    let mut kinds: Vec<Option<GrantKind>> = vec![None];
    kinds.extend(GrantKind::ALL.into_iter().map(Some));
    kinds
        .into_iter()
        .filter_map(|kind| {
            let minutes: Vec<u32> = r
                .actions
                .iter()
                .filter_map(|d| match d {
                    Decision::Grant(k, m) if *k == kind => Some(*m),
                    _ => None,
                })
                .collect();
            if minutes.is_empty() {
                return None;
            }
            let key = kind.map(|k| k.as_str()).unwrap_or("ceiling");
            let label = r
                .grant_labels
                .get(key)
                .cloned()
                .filter(|l| !l.is_empty())
                .unwrap_or_else(|| {
                    match kind {
                        Some(GrantKind::Exact) => "this exact request again",
                        Some(GrantKind::Any) => "anything with this credential",
                        Some(GrantKind::Root) => "every root command from this machine",
                        Some(GrantKind::Host) => "every remote command on this server as this account",
                        _ => "requests like this, up to this risk rating",
                    }
                    .into()
                });
            let confirm = match kind {
                Some(GrantKind::Any) => Some(r.grant_confirm.get("any").cloned().unwrap_or_else(|| {
                    format!(
                        "Approve {label} for the chosen time? Every matching request from this machine is \
                         approved without asking until then, whatever its risk rating."
                    )
                })),
                Some(GrantKind::Host) => Some(r.grant_confirm.get("host").cloned().unwrap_or_else(|| {
                    format!(
                        "Approve {label} for the chosen time? Every one this machine asks for is approved \
                         without asking until then, whatever its risk rating."
                    )
                })),
                Some(GrantKind::Root) => Some(r.grant_confirm.get("root").cloned().unwrap_or_else(|| {
                    format!(
                        "Approve {label} for the chosen time? Every root command from this machine is \
                         approved without asking until then, whatever the command."
                    )
                })),
                _ => r.grant_confirm.get(key).cloned(),
            };
            Some(GrantOption {
                kind,
                label,
                minutes,
                confirm,
            })
        })
        .collect()
}

pub fn duration_label(minutes: u32) -> String {
    let plural = |n: u32, one: &str, many: &str| {
        if n == 1 {
            format!("1 {one}")
        } else {
            format!("{n} {many}")
        }
    };
    if minutes.is_multiple_of(1440) {
        plural(minutes / 1440, "day", "days")
    } else if minutes.is_multiple_of(60) {
        plural(minutes / 60, "hour", "hours")
    } else {
        plural(minutes, "minute", "minutes")
    }
}

/// The extra line an Always confirmation carries when the request is rated high: the broker lets the human choose
/// Always at any risk level, and the rule then covers later requests rated up to that level.
pub const HIGH_RISK_ALWAYS_WARNING: &str =
    "This request is rated high risk: later matching requests will be approved without asking even when they are rated high too.";

fn is_high(r: &PendingRequest) -> bool {
    matches!(
        r.risk.as_ref().and_then(|k| k.level.as_deref()),
        Some("high") | Some("critical")
    )
}

pub fn always_message(r: &PendingRequest, d: Decision) -> String {
    let what = credential_line(r);
    let who = client_name(r);
    // A session is high by code and its rule is bounded by the card instead, so it carries no warning.
    let warn = if r.mode != "session" && is_high(r) {
        format!(" {HIGH_RISK_ALWAYS_WARNING}")
    } else {
        String::new()
    };
    if d == Decision::AlwaysScript {
        return format!(
            "Approve {what} for {who} now, and every later request from this script, without asking?{warn}"
        );
    }
    if r.mode == "session" {
        // The broker stores a session rule bounded by this request and says exactly what it covers.
        let scope = r
            .always_scope
            .clone()
            .unwrap_or_else(|| "sessions on the same hosts and methods".into());
        return format!(
            "Approve this session ({what}) for {who} now, and open later {scope}, up to these limits, without asking?"
        );
    }
    format!("Approve {what} for {who} now, and every later matching request, without asking?{warn}")
}

/// "3 min ago" style age of a request.
pub fn age(created: f64, now: f64) -> String {
    let s = (now - created).max(0.0) as u64;
    match s {
        0..=59 => "just now".into(),
        60..=3599 => format!("{} min ago", s / 60),
        3600..=86399 => format!("{} h ago", s / 3600),
        _ => format!("{} d ago", s / 86400),
    }
}

pub const DETAILS_MAX: usize = 4000;

/// The masked `details` object as indented plain text (keys sorted, header pairs on one line).
pub fn render_details(v: &Value) -> String {
    let mut out = String::new();
    write_value(v, 0, &mut out);
    if out.chars().count() > DETAILS_MAX {
        out = out.chars().take(DETAILS_MAX).collect::<String>() + "\n…";
    }
    out
}

fn is_scalar(v: &Value) -> bool {
    !matches!(v, Value::Object(_) | Value::Array(_))
}

fn scalar(v: &Value) -> String {
    match v {
        Value::Null => "null".into(),
        Value::Bool(b) => b.to_string(),
        Value::Number(n) => match (n.as_i64(), n.as_f64()) {
            (Some(i), _) => i.to_string(),
            (None, Some(f)) if f.fract() == 0.0 && f.abs() < 1e15 => (f as i64).to_string(),
            _ => n.to_string(),
        },
        Value::String(s) => s.clone(),
        _ => String::new(),
    }
}

fn write_value(v: &Value, indent: usize, out: &mut String) {
    let pad = "  ".repeat(indent);
    match v {
        Value::Object(o) => {
            let mut keys: Vec<&String> = o.keys().collect();
            keys.sort();
            for k in keys {
                let val = &o[k];
                if is_scalar(val) {
                    out.push_str(&format!("{pad}{k}: {}\n", scalar(val)));
                } else {
                    out.push_str(&format!("{pad}{k}:\n"));
                    write_value(val, indent + 1, out);
                }
            }
        }
        Value::Array(a) => {
            for item in a {
                if is_scalar(item) {
                    out.push_str(&format!("{pad}- {}\n", scalar(item)));
                } else if let Value::Array(inner) = item.clone() {
                    if inner.iter().all(is_scalar) {
                        let joined: Vec<String> = inner.iter().map(scalar).collect();
                        out.push_str(&format!("{pad}- {}\n", joined.join(": "))); // header pairs
                        continue;
                    }
                    out.push_str(&format!("{pad}-\n"));
                    write_value(item, indent + 1, out);
                } else {
                    out.push_str(&format!("{pad}-\n"));
                    write_value(item, indent + 1, out);
                }
            }
        }
        _ => out.push_str(&format!("{pad}{}\n", scalar(v))),
    }
}

#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum BrokerUrlProblem {
    /// Empty, unparsable, no host, or a scheme other than http/https.
    Invalid,
    /// `http://` to a host that is not this computer: the bearer token would cross the network in clear.
    InsecureHttp,
    /// A user name or password in the address (`https://user@host`): it hides the real host and would be sent.
    UserInfo,
}

/// `https://` is assumed when no scheme is typed. `http://` is accepted only for a loopback host
/// (`127.0.0.1`, `::1`, `localhost`), since every call carries the approver's token. User info is refused; a query
/// or fragment (an address pasted from the browser, `https://broker.example/?view=all`) is dropped, so the paths the
/// app appends always land on the broker.
pub fn parse_broker_url(text: &str) -> Result<String, BrokerUrlProblem> {
    let mut s = text.trim().to_string();
    if s.is_empty() {
        return Err(BrokerUrlProblem::Invalid);
    }
    if !s.contains("://") {
        s = format!("https://{s}");
    }
    let u = url::Url::parse(&s).map_err(|_| BrokerUrlProblem::Invalid)?;
    let host = u
        .host_str()
        .filter(|h| !h.is_empty())
        .ok_or(BrokerUrlProblem::Invalid)?;
    match u.scheme() {
        "https" => {}
        "http" if is_loopback_host(host) => {}
        "http" => return Err(BrokerUrlProblem::InsecureHttp),
        _ => return Err(BrokerUrlProblem::Invalid),
    }
    // `@` anywhere in the authority, even with empty user info (`https://@host`), which the parser drops silently.
    let after_scheme = s.split_once("://").map(|(_, r)| r).unwrap_or("");
    let authority = after_scheme
        .split(['/', '?', '#', '\\'])
        .next()
        .unwrap_or("");
    if authority.contains('@') || !u.username().is_empty() || u.password().is_some() {
        return Err(BrokerUrlProblem::UserInfo);
    }
    let mut u = u;
    u.set_query(None);
    u.set_fragment(None);
    Ok(u.as_str().to_string())
}

pub fn is_loopback_host(host: &str) -> bool {
    let h = host.to_ascii_lowercase();
    h == "127.0.0.1" || h == "::1" || h == "[::1]" || h == "localhost"
}

pub fn broker_url_problem_text(p: BrokerUrlProblem) -> &'static str {
    match p {
        BrokerUrlProblem::InsecureHttp => {
            "Use https:// for the broker. Plain http:// is allowed only for this computer (127.0.0.1, ::1 or \
             localhost), because every call carries your sign-in token."
        }
        BrokerUrlProblem::Invalid => "Enter the broker's address, for example https://broker.example.",
        BrokerUrlProblem::UserInfo => "Leave the user name and password out of the broker's address.",
    }
}

/// `notify.DEVICE_RE`: 1-64 of `A-Za-z0-9_.:-`. Other characters become `-`.
pub fn device_label(name: &str) -> String {
    let mapped: String = name
        .chars()
        .map(|c| {
            if c.is_ascii_alphanumeric() || matches!(c, '_' | '.' | ':' | '-') {
                c
            } else {
                '-'
            }
        })
        .collect();
    let mut out = String::new();
    for c in mapped.chars() {
        if !(c == '-' && out.ends_with('-')) {
            out.push(c);
        }
    }
    let out: String = out.trim_matches('-').chars().take(64).collect();
    if out.is_empty() {
        "linux".into()
    } else {
        out
    }
}

/// The first sign-in step, `GET /v1/approver/config`, explained in terms of what to fix. A broker from before
/// the approver API asks for an agent client key on every path (401); a site behind a sign-in proxy (the
/// approval site) redirects to a login page.
pub fn describe_config_error(e: &Error) -> String {
    match e {
        Error::Http(401 | 403) => "This broker is too old for the app, or this is not its client URL. Update the \
                                   broker to a version with the approver API, then add approver_api to its config."
            .into(),
        Error::InvalidResponse => "That address did not answer like the broker's client API. Enter the approval \
                                   site's address or the client URL (the one agents use)."
            .into(),
        e => describe(e),
    }
}

/// A fixed, short message for the user. Never includes response bodies.
pub fn describe(e: &Error) -> String {
    match e {
        Error::Http(404) => {
            "This broker has no approver API. Add approver_api to its config and restart it.".into()
        }
        Error::Http(s) => format!("The broker answered HTTP {s}."),
        Error::RateLimited { .. } => {
            "The broker is rate-limiting this app. Try again in a minute.".into()
        }
        Error::Unavailable { .. } => {
            "The broker can't reach its identity provider right now. Try again shortly.".into()
        }
        Error::InvalidResponse => "The broker's answer was not what this app expects.".into(),
        Error::Network => "Can't reach the server.".into(),
        Error::SignInRequired => "Sign in again.".into(),
        Error::DiscoveryFailed => {
            "The identity provider's discovery document is missing or invalid.".into()
        }
        Error::StateMismatch => "The sign-in answer did not match this sign-in. Try again.".into(),
        Error::AuthorizationFailed(code) => {
            let code: String = code.chars().take(64).collect();
            format!("The identity provider refused the sign-in ({code}).")
        }
        Error::TokenRequestFailed(s) => {
            format!("The identity provider's token endpoint answered HTTP {s}.")
        }
        Error::OidcInvalidResponse => {
            "The identity provider's answer was not what this app expects.".into()
        }
        Error::LinkInvalid => {
            "The approval site did not give a usable client API URL. Enter the client URL (the one \
                               agents use) instead."
                .into()
        }
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    use crate::models::Risk;
    use serde_json::json;

    fn v2(ai: bool) -> PendingRequest {
        let mut r = PendingRequest::sample("x");
        r.prompt = Some(crate::models::Prompt {
            credential: "github-pat".into(),
            description:
                "Posts a review comment on pull request 1234 asking for the test to be fixed."
                    .into(),
            short: "Posts a review comment on PR 1234.".into(),
            ai,
            risk: Some("medium".into()),
            machine: "claude (build-01)".into(),
        });
        r
    }

    /// Design v2: credential / "<Risk> risk · <machine>" / the description, marked AI when a model wrote it.
    #[test]
    fn banner_text_is_the_four_facts() {
        let r = v2(true);
        assert_eq!(banner_title(&r), "github-pat");
        assert_eq!(
            banner_body(&r),
            "Medium risk · claude (build-01)\nAI: Posts a review comment on PR 1234."
        );
        assert_eq!(
            banner_body(&v2(false)),
            "Medium risk · claude (build-01)\nPosts a review comment on PR 1234."
        );
        assert_eq!(machine(&r), "claude (build-01)");
        assert_eq!(
            description(&r, false).as_deref(),
            Some("Posts a review comment on pull request 1234 asking for the test to be fixed.")
        );
        assert!(description_is_ai(&r));
    }

    /// "Allow N min" + Deny where the broker offers a default grant and the banner may approve.
    #[test]
    fn banner_offers_allow_n_min_in_place_of_approve() {
        let mut r = v2(true);
        let g = Decision::Grant(Some(GrantKind::Ceiling), 30);
        r.actions.push(g);
        r.default_grant = Some(g);
        assert_eq!(banner_buttons(&r), vec![g, Decision::Deny]);
        assert_eq!(banner_label(g), "Allow 30 min");
        assert_eq!(
            banner_label(Decision::Grant(Some(GrantKind::Exact), 60)),
            "Allow 1 hr"
        );
        r.banner_actions = vec![Decision::Deny]; // approve_max_risk: no Approve, so no Allow either
        assert_eq!(banner_buttons(&r), vec![Decision::Deny]);
    }

    #[test]
    fn banner_text() {
        let mut r = PendingRequest::sample("x");
        assert_eq!(banner_title(&r), "Secret request");
        r.risk = Some(Risk {
            level: Some("low".into()),
            reasons: vec![],
        });
        assert_eq!(banner_title(&r), "Secret request [LOW]");
        r.summary = Some("secret summary".into());
        assert_eq!(banner_body(&r), "github from agent");
        r.credentials.clear();
        r.client.name = None;
        assert_eq!(banner_body(&r), "http from an unknown client");
    }

    #[test]
    fn grant_options_group_by_kind_with_the_brokers_words() {
        let mut r = PendingRequest::sample("x");
        r.actions = vec![
            Decision::Deny,
            Decision::Approve,
            Decision::Grant(Some(GrantKind::Any), 15),
            Decision::Grant(Some(GrantKind::Exact), 15),
            Decision::Grant(Some(GrantKind::Exact), 60),
            Decision::Grant(Some(GrantKind::Any), 60),
        ];
        r.grant_labels
            .insert("exact".into(), "this exact request again".into());
        r.grant_labels.insert(
            "any".into(),
            "anything with this credential: web calls".into(),
        );
        r.grant_confirm
            .insert("any".into(), "Approve anything? Really.".into());
        let o = grant_options(&r);
        assert_eq!(o.len(), 2);
        assert_eq!(
            (o[0].kind, o[0].label.as_str(), &o[0].minutes, &o[0].confirm),
            (
                Some(GrantKind::Exact),
                "this exact request again",
                &vec![15, 60],
                &None
            )
        );
        assert_eq!(o[1].kind, Some(GrantKind::Any));
        assert_eq!(o[1].confirm.as_deref(), Some("Approve anything? Really."));
    }

    #[test]
    fn a_host_grant_has_its_own_minutes_comes_before_any_and_always_asks() {
        let mut r = PendingRequest::sample("x");
        r.actions = vec![
            Decision::Deny,
            Decision::Approve,
            Decision::from_action_id("grant:exact:15").unwrap(),
            Decision::from_action_id("grant:exact:60").unwrap(),
            Decision::from_action_id("grant:host:15").unwrap(),
            Decision::from_action_id("grant:host:60").unwrap(),
            Decision::from_action_id("grant:host:240").unwrap(),
            Decision::from_action_id("grant:any:15").unwrap(),
        ];
        r.grant_labels.insert(
            "host".into(),
            "every remote command on ryan@nas with this credential, whatever the command or its risk rating"
                .into(),
        );
        let o = grant_options(&r);
        assert_eq!(
            o.iter().map(|g| g.kind).collect::<Vec<_>>(),
            vec![
                Some(GrantKind::Exact),
                Some(GrantKind::Host),
                Some(GrantKind::Any)
            ]
        );
        assert_eq!(o[0].minutes, vec![15, 60]);
        assert_eq!(o[1].minutes, vec![15, 60, 240]);
        assert!(o[1].label.starts_with("every remote command on ryan@nas"));
        assert!(o[1]
            .confirm
            .as_deref()
            .unwrap()
            .contains("whatever its risk rating"));
        assert_eq!(o[0].confirm, None);
        r.grant_confirm
            .insert("host".into(), "Approve every command there? Really.".into());
        assert_eq!(
            grant_options(&r)[1].confirm.as_deref(),
            Some("Approve every command there? Really.")
        );
        assert_eq!(short_duration(240), "4 hr");
    }

    #[test]
    fn a_grant_detail_names_credentials_client_and_end() {
        assert_eq!(
            grant_detail(&["agent-ssh".into()], "laptop", "14:05"),
            "agent-ssh · client laptop · ends 14:05"
        );
        assert_eq!(grant_detail(&[], "", "14:05"), "ends 14:05");
    }

    #[test]
    fn a_root_grant_is_offered_with_the_brokers_words_and_always_asks() {
        let mut r = PendingRequest::sample("x");
        r.actions = vec![
            Decision::Deny,
            Decision::Approve,
            Decision::from_action_id("grant:root:15").unwrap(),
            Decision::from_action_id("grant:root:30").unwrap(),
        ];
        r.grant_labels.insert(
            "root".into(),
            "every root command from nas, whatever the command, until it expires".into(),
        );
        let o = grant_options(&r);
        assert_eq!(o.len(), 1);
        assert_eq!(o[0].kind, Some(GrantKind::Root));
        assert_eq!(o[0].minutes, vec![15, 30]);
        assert!(o[0].label.starts_with("every root command from nas"));
        assert!(o[0]
            .confirm
            .as_deref()
            .unwrap()
            .contains("Every root command from this machine"));
        r.grant_confirm
            .insert("root".into(), "Approve every root command? Really.".into());
        assert_eq!(
            grant_options(&r)[0].confirm.as_deref(),
            Some("Approve every root command? Really.")
        );
    }

    #[test]
    fn grant_options_from_an_older_broker_and_any_always_asks() {
        let mut r = PendingRequest::sample("x");
        r.actions = vec![
            Decision::Grant(None, 15),
            Decision::Grant(Some(GrantKind::Any), 5),
        ];
        let o = grant_options(&r);
        assert_eq!(o[0].kind, None);
        assert_eq!(o[0].label, "requests like this, up to this risk rating");
        assert_eq!(o[0].confirm, None);
        assert!(o[1]
            .confirm
            .as_deref()
            .unwrap()
            .contains("whatever its risk rating"));
        r.actions = vec![Decision::Approve];
        assert!(grant_options(&r).is_empty());
    }

    #[test]
    fn banner_buttons_follow_banner_actions() {
        let mut r = PendingRequest::sample("x");
        r.banner_actions = vec![Decision::Deny, Decision::Approve, Decision::Always];
        assert_eq!(banner_buttons(&r), vec![Decision::Approve, Decision::Deny]);
        r.banner_actions = vec![Decision::Deny];
        assert_eq!(banner_buttons(&r), vec![Decision::Deny]);
        r.banner_actions = vec![Decision::Approve];
        assert_eq!(banner_buttons(&r), vec![]);
    }

    #[test]
    fn banner_links_and_approve_labels() {
        let mut r = PendingRequest::sample("x");
        assert_eq!(banner_link(&r), None);
        assert_eq!(approve_label(&r), "Approve");
        r.review = Some(crate::models::Review {
            text: "t".into(),
            approve_label: "Run as root".into(),
            confirm: None,
            digest: "d".into(),
        });
        assert_eq!(banner_link(&r), Some(BannerLink::Review));
        assert_eq!(approve_label(&r), "Run as root");
        r.actions = vec![Decision::Deny];
        assert_eq!(banner_link(&r), None);
        r.review = None;
        r.entry_url = Some("https://a.example/credential/x".into());
        assert_eq!(banner_link(&r), Some(BannerLink::EnterValue));
        assert_eq!(BannerLink::EnterValue.label(), "Open to enter value");
    }

    #[test]
    fn banners_of_reviewed_and_value_requests_keep_their_deny() {
        // Security review fix 1: Deny shows next to the Review… / Open to enter value button whenever the broker
        // offers it; Approve never does.
        let mut r = PendingRequest::sample("x");
        r.banner_actions = vec![Decision::Deny, Decision::Approve];
        r.review = Some(crate::models::Review {
            text: "t".into(),
            approve_label: "Run as root".into(),
            confirm: None,
            digest: "d".into(),
        });
        assert_eq!(banner_buttons(&r), vec![Decision::Deny]);
        r.review = None;
        r.actions = vec![Decision::Deny];
        r.banner_actions = vec![Decision::Deny];
        r.entry_url = Some("https://a.example/credential/x".into());
        assert_eq!(banner_buttons(&r), vec![Decision::Deny]);
        assert_eq!(banner_link(&r), Some(BannerLink::EnterValue));
        r.banner_actions = vec![];
        assert_eq!(banner_buttons(&r), vec![]);
    }

    #[test]
    fn durations() {
        assert_eq!(duration_label(1), "1 minute");
        assert_eq!(duration_label(15), "15 minutes");
        assert_eq!(duration_label(60), "1 hour");
        assert_eq!(duration_label(480), "8 hours");
        assert_eq!(duration_label(1440), "1 day");
        assert_eq!(duration_label(2880), "2 days");
        assert_eq!(duration_label(90), "90 minutes");
    }

    #[test]
    fn always_messages() {
        let mut r = PendingRequest::sample("x");
        assert_eq!(
            always_message(&r, Decision::Always),
            "Approve github for agent now, and every later matching request, without asking?"
        );
        assert!(always_message(&r, Decision::AlwaysScript).contains("from this script"));
        r.mode = "session".into();
        assert!(always_message(&r, Decision::Always)
            .contains("open later sessions on the same hosts and methods"));
        r.always_scope = Some("sessions to wss://h/x".into());
        assert!(always_message(&r, Decision::Always)
            .contains("open later sessions to wss://h/x, up to"));
    }

    #[test]
    fn always_message_warns_on_a_high_request() {
        let mut r = PendingRequest::sample("x");
        r.risk = Some(Risk {
            level: Some("medium".into()),
            reasons: vec![],
        });
        assert!(!always_message(&r, Decision::Always).contains("high risk"));
        r.risk = Some(Risk {
            level: Some("high".into()),
            reasons: vec![],
        });
        assert_eq!(
            always_message(&r, Decision::Always),
            format!(
                "Approve github for agent now, and every later matching request, without asking? {HIGH_RISK_ALWAYS_WARNING}"
            )
        );
        assert!(always_message(&r, Decision::AlwaysScript).ends_with(HIGH_RISK_ALWAYS_WARNING));
        r.mode = "session".into(); // high by code, bounded by the card: no warning
        assert!(!always_message(&r, Decision::Always).contains("high risk"));
    }

    #[test]
    fn details_rendering() {
        let v = json!({"url": "https://x", "headers": [["Accept", "json"], ["X", 1]], "n": 2.0, "f": 1.5,
                       "nested": {"b": true, "a": null}, "list": [1, {"k": "v"}]});
        assert_eq!(
            render_details(&v),
            "f: 1.5\nheaders:\n  - Accept: json\n  - X: 1\nlist:\n  - 1\n  -\n    k: v\nn: 2\nnested:\n  a: null\n  b: true\nurl: https://x\n"
        );
        let long = json!({"s": "x".repeat(5000)});
        assert!(render_details(&long).ends_with("\n…"));
    }

    #[test]
    fn broker_urls() {
        assert_eq!(
            parse_broker_url(" broker.example:8800 "),
            Ok("https://broker.example:8800/".into())
        );
        assert_eq!(
            parse_broker_url("https://b.example/base/"),
            Ok("https://b.example/base/".into())
        );
        assert_eq!(
            parse_broker_url("http://127.0.0.1:8800"),
            Ok("http://127.0.0.1:8800/".into())
        );
        assert_eq!(
            parse_broker_url("http://[::1]:8800"),
            Ok("http://[::1]:8800/".into())
        );
        assert_eq!(
            parse_broker_url("http://localhost"),
            Ok("http://localhost/".into())
        );
        assert_eq!(
            parse_broker_url("http://broker.example"),
            Err(BrokerUrlProblem::InsecureHttp)
        );
        assert_eq!(parse_broker_url(""), Err(BrokerUrlProblem::Invalid));
        assert_eq!(parse_broker_url("ftp://x"), Err(BrokerUrlProblem::Invalid));
        assert_eq!(parse_broker_url("https://"), Err(BrokerUrlProblem::Invalid));
    }

    #[test]
    fn broker_urls_refuse_user_info_and_drop_query_and_fragment() {
        for bad in [
            "https://user:pass@broker.example",
            "https://broker.example@evil.example",
            "https://@evil.example",
            "https://:@evil.example",
            "http://user@127.0.0.1:8800",
            "broker.example@evil.example",
        ] {
            assert_eq!(
                parse_broker_url(bad),
                Err(BrokerUrlProblem::UserInfo),
                "{bad}"
            );
        }
        // `@` after the authority is a path character, not user info.
        assert_eq!(
            parse_broker_url("https://b.example/a@b"),
            Ok("https://b.example/a@b".into())
        );
        for pasted in [
            "https://broker.example/?view=all",
            "https://broker.example/#top",
            "https://broker.example/?",
            "https://broker.example/#",
            "https://broker.example?view=all#top",
        ] {
            assert_eq!(
                parse_broker_url(pasted),
                Ok("https://broker.example/".into()),
                "{pasted}"
            );
        }
        // Normalised output parses to itself (launch re-checks the saved URL this way).
        let once = parse_broker_url("https://b.example/base/?q=1").unwrap();
        assert_eq!(parse_broker_url(&once), Ok(once.clone()));
        assert_eq!(once, "https://b.example/base/");
    }

    #[test]
    fn device_labels() {
        assert_eq!(device_label("ryan's desktop"), "ryan-s-desktop");
        assert_eq!(device_label("--a  b--"), "a-b");
        assert_eq!(device_label("é"), "linux");
        assert_eq!(device_label(&"x".repeat(80)).len(), 64);
    }

    #[test]
    fn ages() {
        assert_eq!(age(100.0, 110.0), "just now");
        assert_eq!(age(0.0, 125.0), "2 min ago");
        assert_eq!(age(0.0, 7200.0), "2 h ago");
        assert_eq!(age(0.0, 200000.0), "2 d ago");
    }

    #[test]
    fn error_texts_never_echo_bodies() {
        assert!(describe(&Error::AuthorizationFailed("x".repeat(100))).len() < 120);
        assert!(describe_config_error(&Error::Http(401)).starts_with("This broker is too old"));
        assert!(describe_config_error(&Error::InvalidResponse).contains("approval site"));
        assert!(describe(&Error::LinkInvalid).contains("client URL"));
        assert_eq!(
            describe_config_error(&Error::Network),
            "Can't reach the server."
        );
    }
}
