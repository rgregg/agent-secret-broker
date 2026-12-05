//! `asb rules propose|status`: propose auto-approve rules, exec.readonly entries and guidance for the human.

use crate::approval::status_exit;
use crate::broker;
use crate::exit::{die, EXPIRED, R, USAGE};
use crate::pyfmt::{json_dumps, py_str, srv};
use crate::util::{die_help, source, universal_newlines};
use serde_json::{json, Value};
use std::io::Read;
use std::time::{Duration, Instant};

const MAX_RULES_BODY: usize = 512 * 1024; // what the broker accepts for one rules proposal
const FINAL: [&str; 4] = ["approved", "denied", "expired", "failed"];

fn is_status_id(s: &str) -> bool {
    (8..=64).contains(&s.len())
        && s.bytes()
            .all(|b| b.is_ascii_alphanumeric() || b == b'_' || b == b'-')
}

/// " (reason)" for a failed entry when the broker says why (a class in plain words), else "".
pub(crate) fn why(res: &Value, k: &str, name: &Value) -> String {
    if k != "failed" {
        return String::new();
    }
    match res
        .get("reasons")
        .and_then(Value::as_object)
        .and_then(|r| r.get(&py_str(name)))
    {
        Some(w) if crate::pyfmt::truthy(w) => format!(" ({})", srv(&py_str(w), 80)),
        _ => String::new(),
    }
}

fn print_rules(res: &Value) {
    for k in ["applied", "denied", "failed"] {
        let labels: Vec<String> = res
            .get(k)
            .and_then(Value::as_array)
            .map(|a| {
                a.iter()
                    .map(|v| srv(&py_str(v), 160) + &why(res, k, v))
                    .collect()
            })
            .unwrap_or_default();
        for label in &labels {
            println!("{k}: {label}");
        }
        if labels.is_empty() {
            println!("{k}: -");
        }
    }
}

/// Exit code for a finished proposal: 0 if something was applied.
fn exit_for(r: &Value) -> i32 {
    let status = r.get("status").map(py_str).unwrap_or_default();
    if status == "approved" {
        let applied = r
            .get("rules")
            .and_then(|g| g.get("applied"))
            .is_some_and(crate::pyfmt::truthy);
        return if applied { 0 } else { crate::exit::BROKER };
    }
    status_exit(&status)
}

pub fn run(argv: &[String]) -> R {
    if argv.first().map(String::as_str) == Some("status") {
        if argv.len() != 2 || !is_status_id(&argv[1]) {
            return Err(die_help("rules"));
        }
        let client = broker::client()?;
        let (code, r) = broker::call(
            &client,
            &format!("/v1/requests/{}?wait=0", argv[1]),
            None,
            15,
        )?;
        if code != 200 {
            return Err(die(
                broker::error_text(&r, &format!("broker returned {code}")),
                crate::exit::BROKER,
            ));
        }
        let status = r.get("status").map(py_str).unwrap_or_default();
        if !FINAL.contains(&status.as_str()) {
            println!("pending");
            return Ok(0);
        }
        if !r.get("rules").is_some_and(Value::is_object) {
            return Err(die(
                format!("{} is not a rules proposal", argv[1]),
                crate::exit::BROKER,
            ));
        }
        print_rules(r.get("rules").unwrap_or(&Value::Null));
        return Ok(exit_for(&r));
    }
    if argv.len() != 3 || argv[0] != "propose" || argv[1] != "--file" {
        return Err(die_help("rules"));
    }
    let raw = if argv[2] == "-" {
        let mut s = String::new();
        std::io::stdin().read_to_string(&mut s).map(|_| s)
    } else {
        std::fs::read_to_string(&argv[2])
    };
    let data: Value = raw
        .map_err(|e| e.to_string())
        .and_then(|t| serde_json::from_str(&universal_newlines(&t)).map_err(|e| e.to_string()))
        .map_err(|e| die(format!("cannot read the proposal: {e}"), USAGE))?;
    let Value::Object(mut payload) = data else {
        return Err(die(
            "the proposal must be one JSON object: {\"rules\": [...], \"exec_readonly\": [...], \"guidance\": [...]}",
            USAGE,
        ));
    };
    payload.insert("mode".into(), json!("rules"));
    payload.insert("source".into(), json!(source()));
    let payload = Value::Object(payload);
    if json_dumps(&payload, None).len() > MAX_RULES_BODY {
        return Err(die(
            format!("the proposal is larger than {MAX_RULES_BODY} bytes"),
            USAGE,
        ));
    }
    let client = broker::client()?;
    let (code, r) = broker::call(&client, "/v1/requests", Some(&payload), 40)?;
    if code != 202 {
        return Err(die(
            broker::error_text(&r, &format!("broker returned {code}")),
            crate::exit::BROKER,
        ));
    }
    eprintln!("asb: proposal {} sent", py_str(&r["id"]));
    let status = py_str(&r["status"]);
    if ["denied", "expired", "failed"].contains(&status.as_str()) {
        let why = r
            .get("error")
            .filter(|e| crate::pyfmt::truthy(e))
            .map(|e| srv(&py_str(e), 160))
            .unwrap_or_else(|| srv(&status, 160));
        return Err(die(why, status_exit(&status)));
    }
    eprintln!("asb: waiting for approval... the human reviews each entry on the approval page");
    let deadline = Instant::now()
        + Duration::from_secs_f64(r["expires_in"].as_f64().unwrap_or(0.0).max(0.0) + 15.0);
    let id = py_str(&r["id"]);
    while Instant::now() < deadline {
        let (_, r2) = broker::call(&client, &format!("/v1/requests/{id}?wait=25"), None, 40)?;
        let s = r2.get("status").map(py_str).unwrap_or_default();
        if FINAL.contains(&s.as_str()) {
            print_rules(r2.get("rules").unwrap_or(&Value::Null));
            return Ok(exit_for(&r2));
        }
    }
    Err(die("timed out waiting for approval", EXPIRED))
}
