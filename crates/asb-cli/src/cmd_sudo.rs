//! `asb sudo -- command`: run a command as root through the root helper, after a human approves it.

use crate::exit::{die, R, USAGE};
use crate::util::die_help;
use std::process::{Command, Stdio};
use std::time::Duration;

const ROOT_EXEC: &str = "/usr/local/sbin/asb-root-exec";

/// Whether the installed helper takes `--ticket`: it says so in `--version`, which it answers as any user (no sudo).
/// An older helper refuses `--version` (it is not root), and that counts as no.
fn helper_takes_tickets(helper: &str) -> bool {
    Command::new(helper)
        .arg("--version")
        .stdin(Stdio::null())
        .stderr(Stdio::null())
        .output()
        .map(|o| o.status.success() && String::from_utf8_lossy(&o.stdout).contains("(tickets)"))
        .unwrap_or(false)
}

/// A single-use ticket from the broker, with this machine's own client key, so the helper's request (made with the
/// helper's key) also appears in this client's `asb audit`. Best effort: without one the command still goes to the
/// human; only the audit view is missing.
fn ticket() -> Option<String> {
    let client = asb_client::Client::with_user_agent(
        crate::broker::config_quiet()?,
        crate::broker::USER_AGENT,
    );
    let body = serde_json::json!({});
    match client.json("/v1/sudo/ticket", Some(&body), Duration::from_secs(15)) {
        Ok((200, v)) => v
            .get("ticket")
            .and_then(|t| t.as_str())
            .filter(|t| asb_proto::valid_ticket(t))
            .map(str::to_string),
        Ok((404, _)) => None, // an older broker
        Ok((_, v)) => {
            let why = v
                .get("error")
                .and_then(|e| e.as_str())
                .unwrap_or("no reason given");
            eprintln!(
                "asb: note: this request will not show in `asb audit` ({})",
                crate::pyfmt::srv(why, 160)
            );
            None
        }
        Err(_) => None, // the helper reports an unreachable broker itself
    }
}

pub fn run(argv: &[String]) -> R {
    if argv.first().map(String::as_str) == Some("--") && argv.len() > 1 {
        // sudoers allows only the installed path, so overriding it cannot escalate
        let helper = std::env::var("ASB_ROOT_EXEC")
            .ok()
            .filter(|v| !v.is_empty())
            .unwrap_or_else(|| ROOT_EXEC.to_string());
        let mut cmd = Command::new("sudo");
        cmd.arg("-n").arg(&helper);
        if helper_takes_tickets(&helper) {
            if let Some(t) = ticket() {
                cmd.arg("--ticket").arg(t);
            }
        }
        return match cmd.arg("--").args(&argv[1..]).status() {
            Ok(status) => {
                let code = status.code().unwrap_or_else(|| {
                    use std::os::unix::process::ExitStatusExt;
                    128 + status.signal().unwrap_or(0)
                });
                if code == 1 && !std::path::Path::new(&helper).exists() {
                    eprintln!(
                        "asb: the root helper is not installed at {helper}; ask the human to install it (docs/root-exec.md). Do not ask for a sudo password"
                    );
                }
                Ok(code)
            }
            Err(e) if e.kind() == std::io::ErrorKind::NotFound => {
                Err(die("sudo is not installed on this machine", USAGE))
            }
            Err(e) => Err(die(format!("cannot run sudo: {e}"), USAGE)),
        };
    }
    Err(die_help("sudo"))
}
