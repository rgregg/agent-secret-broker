//! Talking to the broker for the CLI: where the config comes from, one JSON call, and the "ask a human and wait"
//! flow every approved command shares.

use crate::exit::{die, Die, BROKER};
use crate::pyfmt::srv;
use asb_client::{Client, Config, Error};
use serde_json::Value;
use std::time::Duration;

/// The client's version: the one place it is written. The broker's idea of the newest client
/// (`LATEST_CLIENT_VERSION` in secret_broker/clientver.py) is pinned to it by tests/test_client_versions.py.
macro_rules! cli_version {
    () => {
        "1.4"
    };
}
pub const CLI_VERSION: &str = cli_version!();
/// What every request sends (not the HTTP library's default: Cloudflare blocks that).
pub const USER_AGENT: &str = concat!(
    "asb/",
    cli_version!(),
    " (+https://github.com/rgregg/agent-secret-broker)"
);

/// `SECRET_BROKER_URL` and `SECRET_BROKER_KEY`, else `~/.config/secret-broker/client.json`.
pub fn config() -> Result<Config, Die> {
    config_quiet().ok_or_else(|| {
        die(
            "no broker config (set SECRET_BROKER_URL/KEY or ~/.config/secret-broker/client.json)",
            crate::exit::USAGE,
        )
    })
}

/// The same config as `config`, or `None` without saying anything (for a best-effort call).
pub fn config_quiet() -> Option<Config> {
    let env = |k: &str| std::env::var(k).ok().filter(|v| !v.is_empty());
    let (url, key) = match (env("SECRET_BROKER_URL"), env("SECRET_BROKER_KEY")) {
        (Some(u), Some(k)) => (u, k),
        _ => from_file()?,
    };
    Some(Config {
        url: url.trim_end_matches('/').to_string(),
        key,
    })
}

fn from_file() -> Option<(String, String)> {
    let home = std::env::var("HOME").ok()?;
    let text = std::fs::read_to_string(format!("{home}/.config/secret-broker/client.json")).ok()?;
    let v: Value = serde_json::from_str(&text).ok()?;
    Some((
        v.get("url")?.as_str()?.to_string(),
        v.get("key")?.as_str()?.to_string(),
    ))
}

pub fn client() -> Result<Client, Die> {
    Ok(Client::with_user_agent(config()?, USER_AGENT))
}

static SIGPIPE_IGNORED: std::sync::atomic::AtomicBool = std::sync::atomic::AtomicBool::new(false);

/// From now on a write to a socket the peer has closed is an error to report, not a signal that ends the process.
/// (`main` leaves SIGPIPE at its default so `asb list | head` stops quietly; sockets must not inherit that.)
pub fn ignore_sigpipe() {
    // SAFETY: setting a signal to "ignore" has no preconditions.
    unsafe { libc::signal(libc::SIGPIPE, libc::SIG_IGN) };
    SIGPIPE_IGNORED.store(true, std::sync::atomic::Ordering::SeqCst);
}

/// One call to the broker. A GET when `body` is `None`, else a POST. `Err` (after saying why) if the broker cannot
/// be reached; otherwise the HTTP status and parsed body, whatever the status.
pub fn call(
    client: &Client,
    path: &str,
    body: Option<&Value>,
    timeout_s: u64,
) -> Result<(u16, Value), Die> {
    // For the length of the call only, unless a long-running command has already made it permanent.
    let restore = (!SIGPIPE_IGNORED.load(std::sync::atomic::Ordering::SeqCst))
        // SAFETY: as above.
        .then(|| unsafe { libc::signal(libc::SIGPIPE, libc::SIG_IGN) });
    let result = client.json(path, body, Duration::from_secs(timeout_s));
    if let Some(previous) = restore {
        // SAFETY: `previous` is the handler this process had a moment ago.
        unsafe { libc::signal(libc::SIGPIPE, previous) };
    }
    if let Ok((code, answer)) = &result {
        if (200..300).contains(code) {
            crate::update_notice::maybe_notice(answer);
            crate::agent_notice::maybe_notice();
        }
    }
    result.map_err(|e| match e {
        Error::Unreachable(m) => die(format!("cannot reach broker: {m}"), BROKER),
        other => die(format!("cannot reach broker: {other}"), BROKER),
    })
}

/// The `error` text of a broker answer, cleaned for a terminal; `fallback` if it has none.
pub fn error_text(r: &Value, fallback: &str) -> String {
    match r.get("error") {
        Some(Value::String(s)) if !s.is_empty() => srv(s, 160),
        _ => srv(fallback, 160),
    }
}
