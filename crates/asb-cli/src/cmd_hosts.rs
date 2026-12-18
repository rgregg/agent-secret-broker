//! `asb hosts list|import|set`: read the human's machine names, or propose new ones (the human applies them).

use crate::broker;
use crate::exit::{die, BROKER, NOT_FOUND, R, USAGE};
use crate::pyfmt::{json_dumps, py_str};
use crate::util::{die_help, universal_newlines};
use serde_json::{json, Map, Value};
use std::io::Read;

fn list(rest: &[String]) -> R {
    let as_json = match rest {
        [] => false,
        [flag] if flag == "--json" => true,
        _ => return Err(die_help("hosts")),
    };
    let client = broker::client()?;
    let (code, r) = broker::call(&client, "/v1/machines", None, 40)?;
    if code != 200 {
        return Err(die(
            broker::error_text(&r, &format!("broker returned {code}")),
            BROKER,
        ));
    }
    let machines = r
        .get("machines")
        .and_then(Value::as_array)
        .ok_or_else(|| die("the broker's answer has no machine list", BROKER))?;
    if as_json {
        println!("{}", json_dumps(&r["machines"], Some(2)));
        return Ok(0);
    }
    if machines.is_empty() {
        eprintln!("asb: no machines are named yet");
        return Ok(NOT_FOUND);
    }
    eprintln!("NAME\tADDRESSES\tNOTE   (columns; use --json for scripts)");
    for m in machines {
        let ids: Vec<String> = ["addresses", "fingerprints"]
            .iter()
            .filter_map(|k| m.get(*k).and_then(Value::as_array))
            .flatten()
            .map(py_str)
            .collect();
        let note = match m.get("note") {
            Some(Value::String(s)) => s.clone(),
            _ => String::new(),
        };
        println!("{}\t{}\t{}", py_str(&m["name"]), ids.join(","), note);
    }
    Ok(0)
}

fn read_file(arg: &str) -> Result<Value, crate::exit::Die> {
    let raw = if arg == "-" {
        let mut s = String::new();
        std::io::stdin().read_to_string(&mut s).map(|_| s)
    } else {
        std::fs::read_to_string(arg)
    };
    raw.map_err(|e| e.to_string())
        .and_then(|t| serde_json::from_str(&universal_newlines(&t)).map_err(|e| e.to_string()))
        .map_err(|e| die(format!("cannot read the machine list: {e}"), USAGE))
}

pub fn run(argv: &[String]) -> R {
    let sub = argv.first().map(String::as_str);
    if sub == Some("list") {
        return list(&argv[1..]);
    }
    let mut payload = Map::new();
    let mut rest: &[String];
    if sub == Some("import") && argv.len() >= 2 {
        let data = read_file(&argv[1])?;
        let machines = match data {
            Value::Object(mut o) => o.remove("machines").unwrap_or(Value::Null),
            other => other,
        };
        payload.insert("machines".into(), machines);
        rest = &argv[2..];
        if rest.len() == 2 && rest[0] == "--label" {
            payload.insert("label".into(), json!(rest[1]));
            rest = &[];
        }
    } else if sub == Some("set") && argv.len() >= 3 && !argv[1].starts_with('-') {
        let n = argv[2..]
            .iter()
            .position(|a| a.starts_with("--"))
            .map_or(argv.len(), |i| i + 2);
        let (fps, addrs): (Vec<&String>, Vec<&String>) =
            argv[2..n].iter().partition(|a| a.starts_with("SHA256:"));
        let mut entry = Map::new();
        entry.insert("name".into(), json!(argv[1]));
        entry.insert("addresses".into(), json!(addrs));
        entry.insert("fingerprints".into(), json!(fps));
        rest = &argv[n..];
        if rest.len() >= 2 && rest[0] == "--note" {
            entry.insert("note".into(), json!(rest[1]));
            rest = &rest[2..];
        }
        payload.insert("machines".into(), json!([Value::Object(entry)]));
    } else {
        return Err(die_help("hosts"));
    }
    if !rest.is_empty() {
        return Err(die_help("hosts"));
    }
    let client = broker::client()?;
    let (code, r) = broker::call(
        &client,
        "/v1/machines/propose",
        Some(&Value::Object(payload)),
        40,
    )?;
    for p in r
        .get("problems")
        .and_then(Value::as_array)
        .into_iter()
        .flatten()
    {
        eprintln!("asb: skipped: {}", py_str(p));
    }
    if code != 202 {
        return Err(die(
            broker::error_text(&r, &format!("broker returned {code}")),
            BROKER,
        ));
    }
    let n = r.get("entries").and_then(Value::as_u64).unwrap_or(0);
    eprintln!(
        "asb: proposal {} staged ({n} machine{}); the human applies or discards it on the Policies page",
        py_str(&r["proposal"]),
        if n == 1 { "" } else { "s" }
    );
    Ok(0)
}
