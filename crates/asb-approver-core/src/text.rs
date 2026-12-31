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
        Some("high") => "High risk",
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

/// Banner body (design v2): the review's question first when the main button answers one (a cut banner still
/// shows it), then "<Risk> risk · <machine>", then what the agent is trying to do ("AI: " first when a model wrote
/// it). From an older broker: "<credentials> from <client>". Never the target or details.
pub fn banner_body(r: &PendingRequest) -> String {
    let body = banner_facts(r);
    match quick_question(r) {
        Some(q) => format!("{q}\n{body}"),
        None => body,
    }
}

/// The banner body without a review's question: what a settled note and the Missed list show.
pub fn banner_facts(r: &PendingRequest) -> String {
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

/// The main button's title for a decision: "Approve", or "Allow for 30 min" / "Allow for 1 hr".
pub fn quick_title(d: Decision) -> String {
    match d {
        Decision::Grant(_, m) => format!("Allow for {}", short_duration(m)),
        _ => APPROVE.into(),
    }
}

pub const APPROVE: &str = "Approve";
pub const DENY: &str = "Deny";
/// Opens the window on the request: every choice the broker offers, and all of the request.
pub const MORE_OPTIONS: &str = "More options";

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

/// A quick prompt's main button (a banner's first): a decision, or the entry page for a value typed there.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum QuickMain {
    Decide(Decision),
    EnterValue,
}

/// The quick prompt's main button for `r` (the broker's `quick`, decided once for every quick place): Open to
/// enter value for a value typed on the page, else the broker's main button (Approve, or a `risk` timed approval
/// the request offers), else, from an older broker without `quick`, its banner rule (Approve, or the default
/// grant, where the banner may approve and there is no review). `None`: Deny and More options only.
pub fn quick_main(r: &PendingRequest) -> Option<QuickMain> {
    if r.entry_url.is_some() {
        return Some(QuickMain::EnterValue);
    }
    let Some(q) = &r.quick else {
        let a = &r.banner_actions;
        let ok = r.review.is_none()
            && r.hold.is_none()
            && a.contains(&Decision::Approve)
            && r.actions.contains(&Decision::Approve);
        return ok.then(|| QuickMain::Decide(r.default_grant.unwrap_or(Decision::Approve)));
    };
    let p = q.primary.as_ref()?;
    if p.action == "enter" {
        return None; // no entry page to open
    }
    let d = Decision::from_action_id(&p.action)?;
    ((d == Decision::Approve || d.is_quick_grant()) && r.actions.contains(&d))
        .then_some(QuickMain::Decide(d))
}

/// The review question the main button's tap answers (shown with it), if it has one.
pub fn quick_question(r: &PendingRequest) -> Option<String> {
    if !matches!(quick_main(r), Some(QuickMain::Decide(_))) {
        return None;
    }
    // (no `quick`: an older broker's banner never approves a reviewed kind)
    let q = r.quick.as_ref()?.primary.as_ref()?.confirm.clone()?;
    (!q.is_empty()).then(|| format!("{q} Approving answers yes."))
}

/// The review an approval from the quick prompt is sent with: the broker's digest, confirmed when it asks a
/// question (the tap is the answer, shown with the button). `None` for a kind without a review.
pub fn quick_reviewed(r: &PendingRequest) -> Option<crate::models::Reviewed> {
    let p = r.quick.as_ref()?.primary.as_ref()?;
    p.reviewed.as_ref().map(|d| crate::models::Reviewed {
        digest: d.clone(),
        confirmed: p.confirm.as_deref().is_some_and(|c| !c.is_empty()),
    })
}

/// Whether the quick prompt offers Deny: the broker's (`quick.deny`), else the older broker's banner rule.
pub fn quick_deny(r: &PendingRequest) -> bool {
    r.actions.contains(&Decision::Deny)
        && match &r.quick {
            Some(q) => q.deny.is_some(),
            None => r.banner_actions.contains(&Decision::Deny),
        }
}

/// The banner's decision buttons, in order: the main one (when it decides) and Deny. The entry page's button and
/// More options are added around them by the app.
pub fn banner_buttons(r: &PendingRequest) -> Vec<Decision> {
    let mut out = Vec::new();
    if let Some(QuickMain::Decide(d)) = quick_main(r) {
        out.push(d);
    }
    if quick_deny(r) {
        out.push(Decision::Deny);
    }
    out
}

/// A banner button's label.
pub fn banner_label(d: Decision) -> String {
    match d {
        Decision::Deny => DENY.into(),
        _ => quick_title(d),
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

/// The text of the Approve button: the review's label (for example "Run as root"), else "Approve".
pub fn approve_label(r: &PendingRequest) -> String {
    r.review
        .as_ref()
        .map(|v| v.approve_label.clone())
        .filter(|l| !l.is_empty())
        .unwrap_or_else(|| "Approve".into())
}

/// One way to keep approving for a while that a request offers: its kind, what it covers in the broker's words,
/// the minutes offered and the broker's question to ask first (always one for `any`).
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct GrantOption {
    pub kind: GrantKind,
    pub label: String,
    pub minutes: Vec<u32>,
    pub confirm: Option<String>,
}

fn kind_label(
    r: &PendingRequest,
    labels: &std::collections::BTreeMap<String, String>,
    k: GrantKind,
) -> String {
    labels
        .get(k.as_str())
        .or_else(|| r.grant_labels.get(k.as_str()))
        .cloned()
        .filter(|l| !l.is_empty())
        .unwrap_or_else(|| {
            match k {
                GrantKind::Risk => "requests like this, up to this risk rating",
                GrantKind::Any => "anything with this credential",
            }
            .into()
        })
}

/// The timed options of `r`, narrowest first, from its `actions` with the broker's `grant_labels` and
/// `grant_confirm`. `any` always asks first (a plain question when the broker gave none).
pub fn grant_options(r: &PendingRequest) -> Vec<GrantOption> {
    GrantKind::ALL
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
            let label = kind_label(r, &r.grant_labels, kind);
            let confirm = r
                .grant_confirm
                .get(kind.as_str())
                .cloned()
                .filter(|q| !q.is_empty())
                .or_else(|| {
                    kind.asks_first().then(|| {
                        format!(
                            "Approve {label} for the chosen time? Every matching request from this machine is \
                             approved without asking until then, whatever its risk rating."
                        )
                    })
                });
            Some(GrantOption {
                kind,
                label,
                minutes,
                confirm,
            })
        })
        .collect()
}

/// One Always a request offers: its kind, what it covers and the question asked first (always one).
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct AlwaysOption {
    pub kind: GrantKind,
    pub label: String,
    pub confirm: String,
}

/// The Always options of `r`, narrowest first, with the broker's `always_labels` and `always_confirm`.
pub fn always_options(r: &PendingRequest) -> Vec<AlwaysOption> {
    GrantKind::ALL
        .into_iter()
        .filter(|k| r.actions.contains(&Decision::Always(*k)))
        .map(|kind| {
            let label = kind_label(r, &r.always_labels, kind);
            let confirm = r
                .always_confirm
                .get(kind.as_str())
                .cloned()
                .filter(|q| !q.is_empty())
                .unwrap_or_else(|| format!("Always approve {label}, without asking?"));
            AlwaysOption {
                kind,
                label,
                confirm,
            }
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

    fn quick(
        primary: Option<(&str, Option<&str>, Option<&str>)>,
        deny: bool,
    ) -> crate::models::Quick {
        crate::models::Quick {
            primary: primary.map(|(a, rv, c)| crate::models::QuickPrimary {
                action: a.into(),
                label: String::new(),
                reviewed: rv.map(Into::into),
                confirm: c.map(Into::into),
            }),
            deny: deny.then(|| "Deny".into()),
            more: "More options".into(),
        }
    }

    /// The broker's quick prompt decides the banner: its main button (Approve, or "Allow for N min"), then Deny.
    #[test]
    fn the_banner_is_the_brokers_quick_prompt() {
        let mut r = v2(true);
        let g = Decision::Grant(GrantKind::Risk, 30);
        r.actions = vec![Decision::Deny, Decision::Approve, g];
        r.quick = Some(quick(Some(("grant:risk:30", None, None)), true));
        assert_eq!(quick_main(&r), Some(QuickMain::Decide(g)));
        assert_eq!(banner_buttons(&r), vec![g, Decision::Deny]);
        assert_eq!(banner_label(g), "Allow for 30 min");
        assert_eq!(
            banner_label(Decision::Grant(GrantKind::Risk, 60)),
            "Allow for 1 hr"
        );
        assert_eq!(banner_label(Decision::Deny), "Deny");
        assert_eq!(quick_reviewed(&r), None);
        // Deny turned off by the action policy; no main button; one the request does not offer.
        r.quick = Some(quick(Some(("approve", None, None)), false));
        assert_eq!(banner_buttons(&r), vec![Decision::Approve]);
        r.quick = Some(quick(None, true));
        assert_eq!(banner_buttons(&r), vec![Decision::Deny]);
        r.quick = Some(quick(Some(("grant:risk:15", None, None)), true));
        assert_eq!(banner_buttons(&r), vec![Decision::Deny]);
        // A one-tap button is never wider than it says: no `any` grant, no Always.
        r.actions.extend([
            Decision::Grant(GrantKind::Any, 30),
            Decision::Always(GrantKind::Risk),
        ]);
        for a in ["grant:any:30", "always:risk", "deny"] {
            r.quick = Some(quick(Some((a, None, None)), true));
            assert_eq!(quick_main(&r), None, "{a}");
        }
    }

    /// A reviewed kind's tap answers its review: Approve stays whatever the length of the request, the digest
    /// goes with it, and the review's question is shown first in the banner.
    #[test]
    fn a_reviewed_kind_is_approved_answering_its_review() {
        let mut r = v2(false);
        r.mode = "sudo".into();
        r.review = Some(crate::models::Review {
            text: "Run as root on h:\n\nreboot".into(),
            approve_label: "Run as root".into(),
            confirm: Some("Run this as root?".into()),
            digest: "d1".into(),
        });
        r.quick = Some(quick(
            Some(("approve", Some("d1"), Some("Run this as root?"))),
            true,
        ));
        assert_eq!(banner_buttons(&r), vec![Decision::Approve, Decision::Deny]);
        assert_eq!(
            quick_reviewed(&r),
            Some(crate::models::Reviewed {
                digest: "d1".into(),
                confirmed: true
            })
        );
        assert_eq!(
            banner_body(&r),
            "Run this as root? Approving answers yes.\nMedium risk · claude (build-01)\nPosts a review comment on PR 1234."
        );
        // A settled note has no button, so no question either.
        assert_eq!(
            banner_facts(&r),
            "Medium risk · claude (build-01)\nPosts a review comment on PR 1234."
        );
        r.quick = Some(quick(Some(("approve", Some("d1"), None)), true));
        assert_eq!(quick_reviewed(&r).map(|v| v.confirmed), Some(false));
        assert_eq!(quick_question(&r), None);
        // No main button: no question either.
        r.quick = Some(quick(None, true));
        assert!(banner_body(&r).starts_with("Medium risk"));
    }

    /// A value typed on the page: Open to enter value (and Deny), never an approval.
    #[test]
    fn a_value_request_opens_its_entry_page() {
        let mut r = PendingRequest::sample("x");
        r.actions = vec![Decision::Deny];
        r.entry_url = Some("https://a.example/credential/x".into());
        r.quick = Some(quick(Some(("enter", None, None)), true));
        assert_eq!(quick_main(&r), Some(QuickMain::EnterValue));
        assert_eq!(banner_buttons(&r), vec![Decision::Deny]);
        assert_eq!(ENTER_VALUE, "Open to enter value");
    }

    /// An older broker (no `quick`): its banner rule, so no Approve on a reviewed or held kind.
    #[test]
    fn an_older_broker_keeps_its_banner_rule() {
        let mut r = PendingRequest::sample("x");
        r.banner_actions = vec![Decision::Deny, Decision::Approve];
        assert_eq!(banner_buttons(&r), vec![Decision::Approve, Decision::Deny]);
        let g = Decision::Grant(GrantKind::Risk, 30);
        r.actions.push(g);
        r.default_grant = Some(g);
        assert_eq!(banner_buttons(&r), vec![g, Decision::Deny]);
        r.review = Some(crate::models::Review {
            text: "t".into(),
            approve_label: "Run as root".into(),
            confirm: None,
            digest: "d".into(),
        });
        assert_eq!(banner_buttons(&r), vec![Decision::Deny]);
        r.review = None;
        r.banner_actions = vec![Decision::Deny];
        assert_eq!(banner_buttons(&r), vec![Decision::Deny]);
        r.banner_actions = vec![];
        assert_eq!(banner_buttons(&r), vec![]);
    }

    #[test]
    fn grant_and_always_options_use_the_brokers_words() {
        let mut r = PendingRequest::sample("x");
        r.actions = vec![
            Decision::Deny,
            Decision::Approve,
            Decision::Grant(GrantKind::Any, 15),
            Decision::Grant(GrantKind::Risk, 15),
            Decision::Grant(GrantKind::Risk, 60),
            Decision::Always(GrantKind::Risk),
        ];
        r.grant_labels.insert(
            "risk".into(),
            "web calls with github rated medium or lower".into(),
        );
        r.grant_confirm
            .insert("any".into(), "Approve anything? Really.".into());
        let o = grant_options(&r);
        assert_eq!(
            o.iter()
                .map(|g| (g.kind, g.minutes.clone()))
                .collect::<Vec<_>>(),
            vec![(GrantKind::Risk, vec![15, 60]), (GrantKind::Any, vec![15])]
        );
        assert_eq!(o[0].label, "web calls with github rated medium or lower");
        assert_eq!(o[0].confirm, None);
        assert_eq!(o[1].label, "anything with this credential");
        assert_eq!(o[1].confirm.as_deref(), Some("Approve anything? Really."));
        r.grant_confirm.clear();
        assert!(grant_options(&r)[1]
            .confirm
            .as_deref()
            .unwrap()
            .contains("whatever its risk rating"));
        // A root command's risk grant asks the broker's question.
        r.grant_confirm
            .insert("risk".into(), "Approve every root command from h?".into());
        assert_eq!(
            grant_options(&r)[0].confirm.as_deref(),
            Some("Approve every root command from h?")
        );
        let a = always_options(&r);
        assert_eq!(a.len(), 1);
        assert_eq!(a[0].kind, GrantKind::Risk);
        assert_eq!(a[0].label, "web calls with github rated medium or lower"); // the grant's words as a fallback
        assert_eq!(
            a[0].confirm,
            "Always approve web calls with github rated medium or lower, without asking?"
        );
        r.always_labels
            .insert("risk".into(), "github, medium or lower".into());
        r.always_confirm
            .insert("risk".into(), "Always? Really.".into());
        assert_eq!(always_options(&r)[0].confirm, "Always? Really.");
        assert_eq!(always_options(&r)[0].label, "github, medium or lower");
        r.actions = vec![Decision::Approve];
        assert!(grant_options(&r).is_empty() && always_options(&r).is_empty());
    }

    #[test]
    fn risk_words_know_no_critical() {
        assert_eq!(risk_word(Some("high")), "High risk");
        assert_eq!(risk_word(Some("critical")), "Unrated");
        assert_eq!(risk_word(None), "Unrated");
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
    fn a_grant_detail_names_credentials_client_and_end() {
        assert_eq!(
            grant_detail(&["agent-ssh".into()], "laptop", "14:05"),
            "agent-ssh · client laptop · ends 14:05"
        );
        assert_eq!(grant_detail(&[], "", "14:05"), "ends 14:05");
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
