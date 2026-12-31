//! `asb store`, `asb update` and `asb request-credential`: putting a credential in the vault, or asking the human to.

use crate::approval::obtain;
use crate::exit::{die, R, USAGE};
use crate::pyfmt::{py_str, repr};
use crate::util::{check_name, die_help, flag, parse_flags, read_value};
use serde_json::{json, Map, Value};

pub fn store_or_update(argv: &[String]) -> R {
    if argv.len() < 2 {
        return Err(die_help(&argv[0]));
    }
    let ssh = argv[2..].iter().any(|a| a == "--ssh") && argv[0] == "store";
    let keys = argv[2..].iter().any(|a| a == "--keys");
    let help = |c: &str| crate::text_gen::help(c).unwrap_or_default();
    if keys && argv[0] != "store" {
        return Err(die(
            format!(
                "--keys applies to store (change one key with update NAME --var KEY)\n{}",
                help("update")
            ),
            USAGE,
        ));
    }
    if keys && ssh {
        return Err(die(
            format!("--keys does not apply to an ssh key\n{}", help("store")),
            USAGE,
        ));
    }
    let argv: Vec<String> = if ssh || keys {
        argv.iter()
            .filter(|a| *a != "--ssh" && *a != "--keys")
            .cloned()
            .collect()
    } else {
        argv.to_vec()
    };
    // `--keep-old-pins` (update only) takes no value: taken out where a flag name stands, never from NAME or from
    // a flag's value position (so `--pin-from --keep-old-pins H` stays a usage error)
    let mut keep_old = false;
    let argv: Vec<String> = if argv[0] == "update" {
        let mut out: Vec<String> = argv[..2].to_vec();
        let mut i = 2;
        while i < argv.len() {
            if argv[i] == "--keep-old-pins" {
                if keep_old {
                    return Err(die("--keep-old-pins given twice", USAGE));
                }
                keep_old = true;
                i += 1;
                continue;
            }
            out.extend(argv[i..(i + 2).min(argv.len())].iter().cloned());
            i += 2;
        }
        out
    } else {
        argv
    };
    check_name(&argv[1], "NAME")?;
    let op = if argv[0] == "store" {
        "create"
    } else {
        "update"
    };
    let allowed: &[(&str, &str)] = if op == "update" {
        &[
            ("--var", "var"),
            ("--add-host", "add_host"),
            ("--remove-host", "remove_host"),
            ("--pin-from", "pin_from"),
            ("--tls-fingerprint", "tls_fingerprint"),
            ("--host", "host"),
            ("--tls-verify", "tls_verify"),
        ]
    } else {
        &[
            ("--field", "field"),
            ("--item", "item"),
            ("--var", "var"),
            ("--hosts", "hosts"),
        ]
    };
    let f = parse_flags(&argv[2..], allowed)?;
    if op == "update" {
        // a repeated TLS flag would silently replace the earlier one (parse_flags keeps the last value)
        for k in ["--pin-from", "--tls-fingerprint", "--host", "--tls-verify"] {
            let n = argv[2..].iter().step_by(2).filter(|a| *a == k).count();
            if n > 1 {
                return Err(die(
                    format!("{k} given twice (list several hosts as --pin-from H1,H2)"),
                    USAGE,
                ));
            }
        }
    }
    let tls_flags = ["pin_from", "tls_fingerprint", "host", "tls_verify"];
    if op == "update" && (keep_old || tls_flags.iter().any(|k| flag(&f, k).is_some())) {
        return update_tls(&argv[1], &f, keep_old);
    }
    if op == "update" && (flag(&f, "add_host").is_some() || flag(&f, "remove_host").is_some()) {
        let list = |k: &str| -> Vec<String> {
            flag(&f, k)
                .unwrap_or("")
                .split(',')
                .filter(|h| !h.is_empty())
                .map(String::from)
                .collect()
        };
        let (add, remove) = (list("add_host"), list("remove_host"));
        if flag(&f, "var").is_some() || (add.is_empty() && remove.is_empty()) {
            return Err(die_help("update"));
        }
        let payload = json!({"mode": "store", "names": [argv[1]], "op": "update",
                             "add_hosts": add, "remove_hosts": remove});
        let r = obtain(
            payload.as_object().cloned().unwrap_or_default(),
            "waiting for approval...",
        )?;
        let hosts: Vec<String> = r["stored"]["hosts"]
            .as_array()
            .map(|a| a.iter().map(py_str).collect())
            .unwrap_or_default();
        // "updated" only when the broker's answer shows the change: every added host there, no removed one
        let has = |h: &String| hosts.iter().any(|x| x.eq_ignore_ascii_case(h));
        if hosts.is_empty() || !add.iter().all(&has) || remove.iter().any(&has) {
            return Err(die(
                format!(
                    "the broker did not confirm the host change for {}; `asb list` shows its hosts now",
                    argv[1]
                ),
                crate::exit::BROKER,
            ));
        }
        println!(
            "updated: {} may now be used against {}",
            py_str(&r["stored"]["name"]),
            hosts.join(", ")
        );
        return Ok(0);
    }
    if keys && flag(&f, "var").is_some() {
        return Err(die(
            format!(
                "--keys names the variables itself (one per key); leave out --var\n{}",
                help("store")
            ),
            USAGE,
        ));
    }
    let mut payload = Map::new();
    payload.insert("mode".into(), json!("store"));
    payload.insert("names".into(), json!([argv[1]]));
    payload.insert("op".into(), json!(op));
    payload.insert("value".into(), Value::String(read_value()?));
    if ssh {
        payload.insert("ssh".into(), json!(true));
    }
    if keys {
        payload.insert("keys".into(), json!(true));
    }
    for k in ["field", "item", "var"] {
        if let Some(v) = flag(&f, k).filter(|v| !v.is_empty()) {
            payload.insert(k.into(), json!(v));
        }
    }
    if op == "create" {
        let hosts = flag(&f, "hosts").unwrap_or("");
        if hosts.is_empty() && !ssh {
            return Err(die(
                format!(
                    "store needs --hosts (the hosts this credential may be used against)\n{}",
                    crate::text_gen::help("store").unwrap_or_default()
                ),
                USAGE,
            ));
        }
        let list: Vec<&str> = hosts.split(',').filter(|h| !h.is_empty()).collect();
        payload.insert("allowed_hosts".into(), json!(list));
    }
    let r = obtain(payload, "waiting for approval...")?;
    let s = &r["stored"];
    println!(
        "stored: {} ({}) -> item {} field {}",
        py_str(&s["name"]),
        py_str(&s["op"]),
        repr(&py_str(&s["item"])),
        py_str(&s["field"])
    );
    if let Some(vars) = s["vars"].as_array().filter(|v| !v.is_empty()) {
        let names: Vec<String> = vars.iter().map(py_str).collect();
        eprintln!("asb: variables: {}", names.join(", "));
    }
    Ok(0)
}

/// `asb update NAME --pin-from H[,H] | --tls-fingerprint FP [--host H] [--keep-old-pins] | --tls-verify ca`:
/// ask to change how the broker checks the credential's server certificate. No value is read; a human always
/// decides. `--pin-from` is preferred: the broker reads the certificate itself, so the agent never picks the pin.
fn update_tls(name: &str, f: &[(String, String)], keep_old: bool) -> R {
    let other = ["var", "add_host", "remove_host"];
    if other.iter().any(|k| flag(f, k).is_some()) {
        return Err(die(
            format!(
                "a TLS pin change is its own update (no --var, --add-host or --remove-host)\n{}",
                crate::text_gen::help("update").unwrap_or_default()
            ),
            USAGE,
        ));
    }
    let mut payload = json!({"mode": "store", "names": [name], "op": "update"});
    let verify = flag(f, "tls_verify");
    if let Some(v) = verify {
        if v != "ca"
            || keep_old
            || ["pin_from", "tls_fingerprint", "host"]
                .iter()
                .any(|k| flag(f, k).is_some())
        {
            return Err(die(
                format!(
                    "--tls-verify takes ca, alone (it drops every pin)\n{}",
                    crate::text_gen::help("update").unwrap_or_default()
                ),
                USAGE,
            ));
        }
        payload["tls_verify"] = json!("ca");
    } else {
        let mut pins: Vec<Value> = vec![];
        if let Some(list) = flag(f, "pin_from") {
            if list.split(',').any(|h| h.is_empty()) {
                return Err(die_help("update")); // an empty --pin-from, or an empty entry in its list
            }
            pins.extend(list.split(',').map(|h| json!({"host": h})));
        }
        match (flag(f, "tls_fingerprint"), flag(f, "host")) {
            (Some(fp), host) if !fp.is_empty() && host != Some("") => {
                let mut one = json!({"fingerprint": fp});
                if let Some(h) = host {
                    one["host"] = json!(h);
                }
                pins.push(one);
            }
            (None, None) => {}
            _ => return Err(die_help("update")), // --host without --tls-fingerprint, or an empty one of them
        }
        if pins.is_empty() {
            return Err(die_help("update"));
        }
        payload["tls_pins"] = json!(pins);
        if keep_old {
            payload["keep_old_pins"] = json!(true);
        }
    }
    let r = obtain(
        payload.as_object().cloned().unwrap_or_default(),
        "waiting for approval...",
    )?;
    let tls = &r["stored"]["tls"];
    let pins: Option<Vec<String>> = tls["pins"]
        .as_array()
        .map(|a| a.iter().map(py_str).collect());
    let want = if verify.is_some() { "ca" } else { "pin" };
    // "updated" only when the broker's answer shows the change it was asked for
    let pins = match pins {
        Some(p) if tls["mode"].as_str() == Some(want) && (want == "pin") != p.is_empty() => p,
        _ => {
            return Err(die(
                format!("the broker did not confirm the TLS change for {name}; nothing is known to have changed"),
                crate::exit::BROKER,
            ))
        }
    };
    let who = py_str(&r["stored"]["name"]);
    if want == "ca" {
        println!("updated: {who} has no TLS pin; its server certificate must now pass normal verification");
    } else {
        println!("updated: {who} is now pinned to {}", pins.join(", "));
    }
    Ok(0)
}

/// `--ws`: `home-assistant` (the preset), `off` (an existing credential only: JSON null) or a file holding the
/// JSON object. A setup holds placeholders, never a value; the broker validates it before anyone is asked.
fn read_ws_setup(arg: &str, new: bool) -> Result<Value, crate::exit::Die> {
    if arg == "home-assistant" {
        return Ok(json!(arg));
    }
    if arg == "off" {
        if new {
            return Err(die(
                "--ws off applies to an existing credential (a new one starts without WebSocket sessions)",
                USAGE,
            ));
        }
        return Ok(Value::Null);
    }
    let text = std::fs::read_to_string(arg).map_err(|e| {
        if e.kind() == std::io::ErrorKind::InvalidData {
            return die(format!("--ws: {arg} is not valid JSON"), USAGE); // not UTF-8, as Python reports it
        }
        let msg = e.to_string();
        let msg = msg.split(" (os error").next().unwrap_or(&msg).to_string();
        die(format!("--ws: cannot read {arg}: {msg}"), USAGE)
    })?;
    let ws: Value = serde_json::from_str(&text)
        .map_err(|_| die(format!("--ws: {arg} is not valid JSON"), USAGE))?;
    if !ws.is_object() {
        return Err(die("--ws: the file must hold a JSON object", USAGE));
    }
    Ok(ws)
}

pub fn request_credential(argv: &[String]) -> R {
    let help = || crate::text_gen::help("request-credential").unwrap_or_default();
    if argv.is_empty() {
        return Err(die_help("request-credential"));
    }
    check_name(&argv[0], "NAME")?;
    let rest = &argv[1..];
    let (mut opts, mut hosts): (Vec<(String, String)>, Vec<String>) = (vec![], vec![]);
    let (mut i, mut replace, mut resources) = (0, false, Vec::<String>::new());
    while i < rest.len() {
        let k = rest[i].as_str();
        if k == "--replace" {
            if replace {
                return Err(die("--replace given twice", USAGE));
            }
            replace = true;
            i += 1;
            continue;
        }
        if !(["--kind", "--for", "--host", "--var", "--mode", "--ws"].contains(&k)
            || OAUTH2_FLAGS.contains(&k))
            || i + 1 >= rest.len()
        {
            return Err(die(
                format!("unexpected argument {}\n{}", repr(k), help()),
                USAGE,
            ));
        }
        let v = &rest[i + 1];
        if k == "--host" {
            hosts.extend(v.split(',').filter(|h| !h.is_empty()).map(String::from));
        } else if k == "--resource" {
            resources.push(v.clone());
        } else if opts.iter().any(|(key, _)| key == k) {
            return Err(die(format!("{k} given twice"), USAGE));
        } else {
            opts.push((k.to_string(), v.clone()));
        }
        i += 2;
    }
    let get = |k: &str| {
        opts.iter()
            .find(|(key, _)| key == k)
            .map(|(_, v)| v.as_str())
    };
    let purpose = get("--for").unwrap_or("");
    if purpose.trim().is_empty() {
        return Err(die(
            format!("--for \"what it is for\" is required\n{}", help()),
            USAGE,
        ));
    }
    if purpose.chars().count() > 300 {
        return Err(die("--for is limited to 300 characters", USAGE));
    }
    let mut oauth: Vec<&str> = OAUTH2_FLAGS
        .iter()
        .copied()
        .filter(|f| get(f).is_some())
        .collect();
    if !resources.is_empty() {
        oauth.push("--resource");
    }
    if get("--kind") == Some("oauth2") {
        if replace || get("--ws").is_some() || get("--mode").is_some() {
            return Err(die(
                format!(
                    "--kind oauth2 takes no --replace, --ws or --mode (to sign in again, the human uses the credential's page on the Credentials tab)\n{}",
                    help()
                ),
                USAGE,
            ));
        }
        return request_oauth2(&argv[0], &get, purpose, &hosts, &resources);
    }
    let mut ws: Option<Value> = None;
    if let Some(arg) = get("--ws") {
        if replace {
            return Err(die(
                format!(
                    "--replace changes only the value: it takes no --ws\n{}",
                    help()
                ),
                USAGE,
            ));
        }
        let setup = read_ws_setup(arg, get("--kind").is_some())?;
        if get("--kind").is_none() {
            if !hosts.is_empty() || get("--mode").is_some() || get("--var").is_some() {
                return Err(die(
                    format!(
                        "--ws for an existing credential takes only --for: its hosts, mode and variables stay\n{}",
                        help()
                    ),
                    USAGE,
                ));
            }
            let mut payload = Map::new();
            payload.insert("mode".into(), json!("credential"));
            payload.insert("names".into(), json!([argv[0]]));
            payload.insert("ws_change".into(), json!(true));
            payload.insert("ws".into(), setup);
            payload.insert("purpose".into(), json!(purpose));
            obtain(
                payload,
                "waiting for the human to review the WebSocket setup on the approval page...",
            )?;
            println!("ws updated: {}", argv[0]);
            return Ok(0);
        }
        ws = Some(setup);
    }
    if replace {
        if !hosts.is_empty() || get("--kind").is_some() || get("--mode").is_some() {
            return Err(die(
                format!(
                    "--replace changes only the value: it takes no --kind, --host or --mode\n{}",
                    help()
                ),
                USAGE,
            ));
        }
        let mut payload = Map::new();
        payload.insert("mode".into(), json!("credential"));
        payload.insert("names".into(), json!([argv[0]]));
        payload.insert("replace".into(), json!(true));
        payload.insert("purpose".into(), json!(purpose));
        if let Some(v) = get("--var").filter(|v| !v.is_empty()) {
            payload.insert("var".into(), json!(v));
        }
        obtain(
            payload,
            "waiting for the human to enter the new value on the approval page (you will not see it)...",
        )?;
        println!("replaced: {}", argv[0]);
        return Ok(0);
    }
    if let Some(first) = oauth.first() {
        return Err(die(
            format!("{first} applies to --kind oauth2\n{}", help()),
            USAGE,
        ));
    }
    let kind = get("--kind");
    if !matches!(kind, Some("token" | "login")) {
        return Err(die(
            format!("--kind must be token, login or oauth2\n{}", help()),
            USAGE,
        ));
    }
    let mode = get("--mode").unwrap_or("http");
    if !matches!(mode, "http" | "env") {
        return Err(die("--mode must be http or env", USAGE));
    }
    if mode == "http" && hosts.is_empty() {
        return Err(die(
            format!("--mode http needs at least one --host (use --mode env for a credential with no host)\n{}", help()),
            USAGE,
        ));
    }
    let mut payload = Map::new();
    payload.insert("mode".into(), json!("credential"));
    payload.insert("names".into(), json!([argv[0]]));
    payload.insert("kind".into(), json!(kind));
    payload.insert("purpose".into(), json!(purpose));
    payload.insert("hosts".into(), json!(hosts));
    payload.insert("cred_mode".into(), json!(mode));
    if let Some(v) = get("--var").filter(|v| !v.is_empty()) {
        payload.insert("var".into(), json!(v));
    }
    if let Some(setup) = ws {
        payload.insert("ws".into(), setup);
    }
    let r = obtain(
        payload,
        "waiting for the human to enter the credential on the approval page (you will not see the value)...",
    )?;
    println!("stored: {}", py_str(&r["stored"]["name"]));
    eprintln!("asb: see `asb list` for its variables and hosts");
    Ok(0)
}

const OAUTH2_FLAGS: &[&str] = &[
    "--auth-url",
    "--token-url",
    "--issuer",
    "--scope",
    "--resource",
    "--audience",
    "--client-id",
    "--client-auth",
];

/// The host of an http(s) URL, lowercased, when it has no user info or fragment: what `plain_url` checks.
fn url_host(url: &str) -> Option<(String, String)> {
    let (scheme, rest) = url.split_once("://")?;
    let scheme = scheme.to_ascii_lowercase();
    if url.contains('#') {
        return None;
    }
    let end = rest.find(['/', '?']).unwrap_or(rest.len());
    let authority = &rest[..end];
    if authority.contains('@') {
        return None;
    }
    let host = if let Some(v6) = authority.strip_prefix('[') {
        let inner = v6.split(']').next().unwrap_or("");
        // brackets hold an IPv6 literal only (Python's urlsplit refuses `[127.0.0.1]`)
        inner.parse::<std::net::Ipv6Addr>().ok()?;
        inner.to_string()
    } else {
        authority.split(':').next().unwrap_or("").to_string()
    };
    if host.is_empty() {
        return None;
    }
    Some((scheme, host.to_ascii_lowercase()))
}

/// An https URL (http only to a private or loopback IP address, for a test server), or a usage error.
fn plain_url(url: &str, what: &str) -> Result<String, crate::exit::Die> {
    let ok = match url_host(url) {
        Some((scheme, host)) if scheme == "https" => !host.is_empty(),
        Some((scheme, host)) if scheme == "http" => match host.parse::<std::net::IpAddr>() {
            Ok(std::net::IpAddr::V4(ip)) => ip.is_private() || ip.is_loopback(),
            Ok(std::net::IpAddr::V6(ip)) => {
                ip.is_loopback() || (ip.segments()[0] & 0xfe00) == 0xfc00
            }
            Err(_) => false,
        },
        _ => false,
    };
    if !ok {
        return Err(die(format!("{what} must be an https URL"), USAGE));
    }
    Ok(url.to_string())
}

/// The authorization and token endpoints from the issuer's OpenID discovery document (public, no credential). The
/// document must name the same issuer and, when it lists PKCE methods, offer S256.
fn oidc_discover(issuer: &str) -> Result<(String, String), crate::exit::Die> {
    let issuer = plain_url(issuer, "--issuer")?;
    let issuer = issuer.trim_end_matches('/').to_string();
    if issuer.contains('?') {
        // OIDC Discovery 4: the well-known path is appended to the issuer, so it may not have a query
        return Err(die("--issuer must be an https URL without a query", USAGE));
    }
    let path = "/.well-known/openid-configuration";
    let url = format!("{issuer}{path}");
    let doc = match asb_client::anonymous_json(
        &issuer,
        crate::broker::USER_AGENT,
        path,
        None,
        std::time::Duration::from_secs(20),
    ) {
        Ok((200, doc)) => doc,
        Ok(_) => {
            return Err(die(
                format!("--issuer: could not read {url} (HTTPError)"),
                USAGE,
            ))
        }
        Err(class) => {
            return Err(die(
                format!("--issuer: could not read {url} ({class})"),
                USAGE,
            ))
        }
    };
    let named = doc["issuer"].as_str().unwrap_or("").trim_end_matches('/');
    if !doc.is_object() || named != issuer {
        return Err(die(
            format!(
                "--issuer: {url} is not the discovery document of {issuer} (its issuer differs)"
            ),
            USAGE,
        ));
    }
    let (auth, token) = match (
        doc["authorization_endpoint"].as_str(),
        doc["token_endpoint"].as_str(),
    ) {
        (Some(a), Some(t)) => (a.to_string(), t.to_string()),
        _ => {
            return Err(die(
                format!("--issuer: {url} has no authorization_endpoint or token_endpoint"),
                USAGE,
            ))
        }
    };
    if let Some(methods) = doc["code_challenge_methods_supported"].as_array() {
        if !methods.iter().any(|m| m.as_str() == Some("S256")) {
            return Err(die(
                "--issuer: the provider does not offer PKCE with S256",
                USAGE,
            ));
        }
    }
    Ok((auth, token))
}

/// `asb request-credential NAME --kind oauth2`: ask the human to sign in at an OAuth 2.0 provider. Only the
/// non-secret setup is sent; the human enters the client secret and signs in on the approval page, and the broker
/// exchanges the code and keeps the tokens. Nothing secret is read or printed here.
fn request_oauth2<'a>(
    name: &str,
    get: &dyn Fn(&str) -> Option<&'a str>,
    purpose: &str,
    hosts: &[String],
    resources: &[String],
) -> R {
    let help = || crate::text_gen::help("request-credential").unwrap_or_default();
    let (mut auth, mut token) = (
        get("--auth-url").map(String::from),
        get("--token-url").map(String::from),
    );
    if let Some(issuer) = get("--issuer") {
        let (a, t) = oidc_discover(issuer)?;
        auth = auth.or(Some(a));
        token = token.or(Some(t));
    }
    let (auth, token) = match (auth, token) {
        (Some(a), Some(t)) if !a.is_empty() && !t.is_empty() => (a, t),
        _ => {
            return Err(die(
                format!(
                    "--kind oauth2 needs --auth-url and --token-url, or --issuer\n{}",
                    help()
                ),
                USAGE,
            ))
        }
    };
    let mut setup = Map::new();
    setup.insert("auth_url".into(), json!(plain_url(&auth, "--auth-url")?));
    setup.insert("token_url".into(), json!(plain_url(&token, "--token-url")?));
    for (flag, key) in [
        ("--scope", "scope"),
        ("--audience", "audience"),
        ("--client-id", "client_id"),
        ("--client-auth", "client_auth"),
    ] {
        if let Some(v) = get(flag).filter(|v| !v.is_empty()) {
            let v = if key == "scope" {
                v.split_whitespace().collect::<Vec<_>>().join(" ")
            } else {
                v.to_string()
            };
            setup.insert(key.into(), json!(v));
        }
    }
    if !matches!(
        setup.get("client_auth").and_then(Value::as_str),
        None | Some("basic" | "body")
    ) {
        return Err(die("--client-auth must be basic or body", USAGE));
    }
    if resources.len() == 1 {
        setup.insert("resource".into(), json!(resources[0]));
    } else if !resources.is_empty() {
        setup.insert("resource".into(), json!(resources));
    }
    let mut payload = Map::new();
    payload.insert("mode".into(), json!("credential"));
    payload.insert("names".into(), json!([name]));
    payload.insert("kind".into(), json!("oauth2"));
    payload.insert("purpose".into(), json!(purpose));
    payload.insert("hosts".into(), json!(hosts));
    payload.insert("oauth2".into(), Value::Object(setup));
    if let Some(v) = get("--var").filter(|v| !v.is_empty()) {
        payload.insert("var".into(), json!(v));
    }
    let r = obtain(
        payload,
        "waiting for the human to sign in on the approval page (you will not see the client secret or any token)...",
    )?;
    println!("stored: {}", py_str(&r["stored"]["name"]));
    eprintln!("asb: see `asb list` for its variables and hosts");
    Ok(0)
}
