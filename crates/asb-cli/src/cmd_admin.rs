//! `asb admin [clients|broker|credentials|failures]`: the broker's read-only admin views (GET /v1/admin...).
//!
//! They answer only while the human has turned on Admin read for this client on the Clients page; see
//! docs/proposals/agent-read-only-admin.md. Nothing here writes anything, and no view holds a secret value or
//! anything about approvals.

use crate::broker;
use crate::exit::{die, BROKER, NOT_FOUND, R};
use crate::pyfmt::{json_dumps, safe_text};
use crate::util::die_help;
use serde_json::Value;

/// A JSON value as one short, terminal-safe cell.
fn cell(v: &Value) -> String {
    match v {
        Value::Null => "-".into(),
        Value::String(s) if s.is_empty() => "-".into(),
        Value::String(s) => safe_text(s, 200),
        Value::Bool(b) => if *b { "yes" } else { "no" }.into(),
        Value::Array(a) if a.is_empty() => "-".into(),
        Value::Array(a) => a.iter().map(cell).collect::<Vec<_>>().join(","),
        Value::Object(o) => o
            .iter()
            .map(|(k, v)| format!("{}={}", safe_text(k, 64), cell(v)))
            .collect::<Vec<_>>()
            .join(","),
        other => other.to_string(),
    }
}

/// The VERSION column: a sudo helper's client shows the helper's own version, labelled so it is not read as `asb`'s.
fn version_cell(c: &Value) -> String {
    let v = cell(&c["version"]);
    if c.get("kind").and_then(Value::as_str) == Some("sudo_helper") {
        format!("{v} (sudo helper)")
    } else {
        v
    }
}

fn rows<'a>(r: &'a Value, key: &str) -> &'a [Value] {
    r.get(key)
        .and_then(Value::as_array)
        .map(Vec::as_slice)
        .unwrap_or(&[])
}

struct Args {
    view: Option<String>,
    name: Option<String>,
    days: Option<String>,
    outdated: bool,
    json: bool,
}

fn parse(argv: &[String]) -> Result<Args, crate::exit::Die> {
    let mut a = Args {
        view: None,
        name: None,
        days: None,
        outdated: false,
        json: false,
    };
    let mut it = argv.iter();
    while let Some(arg) = it.next() {
        match arg.as_str() {
            "--json" => a.json = true,
            "--outdated" if a.view.as_deref() == Some("clients") => a.outdated = true,
            "--days" if a.view.as_deref() == Some("failures") && a.days.is_none() => {
                let d = it.next().ok_or_else(|| die_help("admin"))?;
                match d.parse::<u32>() {
                    Ok(n) if (1..=30).contains(&n) && d.bytes().all(|b| b.is_ascii_digit()) => {
                        a.days = Some(n.to_string())
                    }
                    _ => return Err(die_help("admin")),
                }
            }
            v if a.view.is_none()
                && ["clients", "broker", "credentials", "failures"].contains(&v) =>
            {
                a.view = Some(v.into())
            }
            n if a.view.as_deref() == Some("credentials")
                && a.name.is_none()
                && !n.starts_with('-') =>
            {
                a.name = Some(n.into())
            }
            _ => return Err(die_help("admin")),
        }
    }
    Ok(a)
}

fn get(path: &str) -> Result<(u16, Value), crate::exit::Die> {
    let client = broker::client()?;
    broker::call(&client, path, None, 40)
}

fn refused(code: u16, r: &Value) -> crate::exit::Die {
    let mut msg = broker::error_text(r, &format!("broker returned {code}"));
    if code == 403 && r.get("code").and_then(Value::as_str) == Some("admin_off") {
        msg.push_str("\nasb: ask the human to turn on Admin read for this client (approval site, Clients page)");
    }
    die(msg, BROKER)
}

pub fn run(argv: &[String]) -> R {
    let a = parse(argv)?;
    let path = match (&a.view, &a.name, &a.days) {
        (None, _, _) => "/v1/admin".to_string(),
        (Some(v), Some(n), _) => {
            if n.is_empty()
                || n.len() > 64
                || !n
                    .bytes()
                    .all(|b| b.is_ascii_alphanumeric() || b"_.-".contains(&b))
            {
                return Err(die(
                    format!("no credential named {}", safe_text(n, 64)),
                    NOT_FOUND,
                ));
            }
            format!("/v1/admin/{v}?name={n}")
        }
        (Some(v), None, Some(d)) => format!("/v1/admin/{v}?days={d}"),
        (Some(v), None, None) => format!("/v1/admin/{v}"),
    };
    let (code, mut r) = get(&path)?;
    if code == 404 && a.name.is_some() {
        return Err(die(broker::error_text(&r, "no such credential"), NOT_FOUND));
    }
    if code != 200 {
        return Err(refused(code, &r));
    }
    if a.outdated {
        if let Some(list) = r.get_mut("clients").and_then(Value::as_array_mut) {
            list.retain(|c| c.get("outdated") == Some(&Value::Bool(true)));
        }
    }
    // clients and credentials: an empty list is exit 1, with --json or without
    let empty = match a.view.as_deref() {
        Some(v @ ("clients" | "credentials")) => rows(&r, v).is_empty(),
        _ => false,
    };
    if a.json {
        println!("{}", json_dumps(&r, Some(2)));
        return Ok(if empty { NOT_FOUND } else { 0 });
    }
    if r.get("truncated") == Some(&Value::Bool(true)) {
        eprintln!("asb: the answer was cut to fit (oldest days first); ask for fewer --days");
    }
    match a.view.as_deref() {
        None => {
            let on = r.get("enabled") == Some(&Value::Bool(true));
            println!("admin read: {}", if on { "on" } else { "off" });
            println!("views: {}", cell(&r["views"]));
            if !on {
                eprintln!("asb: the human turns it on for this client on the approval site's Clients page");
            }
        }
        Some("clients") => {
            let list = rows(&r, "clients");
            if list.is_empty() {
                eprintln!(
                    "asb: {}",
                    if a.outdated {
                        "no client is outdated"
                    } else {
                        "no clients"
                    }
                );
                return Ok(NOT_FOUND);
            }
            eprintln!("NAME\tSTATE\tVERSION\tOUTDATED\tLAST_SEEN\tLAST_SOURCE\tCLAIM\tCREATED   (use --json for scripts)");
            for c in list {
                let me = if c.get("self") == Some(&Value::Bool(true)) {
                    " (this client)"
                } else {
                    ""
                };
                println!(
                    "{}{me}\t{}\t{}\t{}\t{}\t{}\t{}\t{}",
                    cell(&c["name"]),
                    cell(&c["state"]),
                    version_cell(c),
                    cell(&c["outdated"]),
                    cell(&c["last_seen"]),
                    cell(&c["last_source"]),
                    cell(&c["claim_unverified"]),
                    cell(&c["created"])
                );
            }
        }
        Some("broker") => {
            for k in [
                "version",
                "build_time",
                "started_at",
                "uptime_s",
                "latest_client_version",
                "backend_type",
                "notify",
                "client_list",
            ] {
                println!("{k}: {}", cell(&r[k]));
            }
            if let Some(f) = r.get("features").and_then(Value::as_object) {
                let on: Vec<String> = f
                    .iter()
                    .filter(|(_, v)| **v == Value::Bool(true))
                    .map(|(k, _)| safe_text(k, 64))
                    .collect();
                let off: Vec<String> = f
                    .iter()
                    .filter(|(_, v)| **v != Value::Bool(true))
                    .map(|(k, _)| safe_text(k, 64))
                    .collect();
                println!(
                    "features on: {}",
                    if on.is_empty() {
                        "-".into()
                    } else {
                        on.join(",")
                    }
                );
                println!(
                    "features off: {}",
                    if off.is_empty() {
                        "-".into()
                    } else {
                        off.join(",")
                    }
                );
            }
        }
        Some("credentials") => {
            let list = rows(&r, "credentials");
            if list.is_empty() {
                eprintln!("asb: no credentials");
                return Ok(NOT_FOUND);
            }
            eprintln!("NAME\tKIND\tVARS\tALLOWED_HOSTS\tTLS_PINS\tSSH_FINGERPRINT   (use --json for scripts)");
            for c in list {
                println!(
                    "{}\t{}\t{}\t{}\t{}\t{}",
                    cell(&c["name"]),
                    cell(&c["kind"]),
                    cell(&c["vars"]),
                    cell(&c["allowed_hosts"]),
                    cell(&c["tls_pins"]),
                    cell(&c["ssh_fingerprint"])
                );
            }
        }
        Some(_) => {
            if r.get("available") != Some(&Value::Bool(true)) {
                eprintln!("asb: the counts from before the broker started are not available (yet)");
            }
            println!(
                "through: {} ({} days asked; completed UTC days only)",
                cell(&r["through"]),
                cell(&r["days"])
            );
            let sections = [
                ("by client", "by_client", "client"),
                ("by credential", "by_credential", "credential"),
            ];
            for (title, key, who) in sections {
                println!("{title}:");
                let list = rows(&r, key);
                if list.is_empty() {
                    println!("  -");
                }
                for e in list {
                    println!(
                        "  {}\t{}\t{}",
                        cell(&e["day"]),
                        cell(&e[who]),
                        cell(&e["classes"])
                    );
                }
            }
            println!("client sign-ins refused:");
            let list = rows(&r, "auth");
            if list.is_empty() {
                println!("  -");
            }
            for e in list {
                println!(
                    "  {}\tbad key {}\tdisabled {}",
                    cell(&e["day"]),
                    cell(&e["client_auth_failed"]),
                    cell(&e["client_disabled_denied"])
                );
            }
        }
    }
    Ok(0)
}

#[cfg(test)]
mod tests {
    use super::*;
    use serde_json::json;

    fn args(v: &[&str]) -> Vec<String> {
        v.iter().map(|s| s.to_string()).collect()
    }

    #[test]
    fn a_sudo_helpers_version_is_labelled_as_the_helpers() {
        let helper = json!({"version": "0.1.0", "kind": "sudo_helper", "outdated": null});
        assert_eq!(version_cell(&helper), "0.1.0 (sudo helper)");
        assert_eq!(
            version_cell(&json!({"version": "1.4", "kind": "asb"})),
            "1.4"
        );
        assert_eq!(
            version_cell(&json!({"version": "unknown", "kind": ""})),
            "unknown"
        );
        assert_eq!(version_cell(&json!({"version": "1.2"})), "1.2"); // an older broker sends no kind
    }

    #[test]
    fn parses_the_views_and_their_flags() {
        let a = parse(&args(&["failures", "--days", "30", "--json"])).unwrap();
        assert_eq!(a.view.as_deref(), Some("failures"));
        assert_eq!(a.days.as_deref(), Some("30"));
        assert!(a.json);
        let a = parse(&args(&["credentials", "grafana"])).unwrap();
        assert_eq!(a.name.as_deref(), Some("grafana"));
        assert!(parse(&args(&["clients", "--outdated"])).unwrap().outdated);
        assert!(parse(&args(&[])).unwrap().view.is_none());
    }

    #[test]
    fn rejects_what_does_not_belong() {
        for bad in [
            &["failures", "--days", "0"][..],
            &["failures", "--days", "31"],
            &["failures", "--days", "+5"],
            &["failures", "--days"],
            &["broker", "--days", "3"],
            &["broker", "--outdated"],
            &["clients", "extra"],
            &["credentials", "a", "b"],
            &["nosuch"],
            &["clients", "broker"],
        ] {
            assert!(parse(&args(bad)).is_err(), "{bad:?}");
        }
    }

    #[test]
    fn cells_are_terminal_safe() {
        assert_eq!(cell(&json!("a\u{1b}[31mb")), safe_text("a\u{1b}[31mb", 200));
        assert!(!cell(&json!("a\u{1b}[31mb")).contains('\u{1b}'));
        assert_eq!(cell(&json!(null)), "-");
        assert_eq!(cell(&json!(["x", "y"])), "x,y");
        assert_eq!(cell(&json!({"bad_url": 2})), "bad_url=2");
        assert_eq!(cell(&json!(true)), "yes");
    }
}
