//! `asb-root-exec`: run a command as root only after the broker's human approves it.
//!
//! Installed root-owned and named in ONE passwordless sudoers rule; the agent runs
//! `asb-root-exec -- CMD ARGS...` through sudo. This crate does everything except the final exec,
//! so it can be tested without being root: `prepare` checks, asks the broker and returns a `Plan`;
//! `exec` replaces the process. Fails closed at every step; see docs/proposals/root-exec.md.

pub mod resolve;
pub mod scriptcheck;
pub mod trust;

use asb_client::{clean, Client, Config};
use asb_proto::{exit, SudoRequest};
use std::os::unix::process::CommandExt;
use std::path::PathBuf;
use std::process::Command;
use trust::Kind;

pub const CONFIG_PATH: &str = "/etc/secret-broker/root-exec.json";
/// The only places a bare command name is looked up, and the PATH the command runs with.
pub const SECURE_PATH: &[&str] = &[
    "/usr/local/sbin",
    "/usr/local/bin",
    "/usr/sbin",
    "/usr/bin",
    "/sbin",
    "/bin",
];

/// What the helper trusts. `production()` is the only policy the binary uses; tests build their own.
#[derive(Debug, Clone)]
pub struct Policy {
    pub trusted_uid: u32,
    pub trust_root: PathBuf,
    pub config_path: PathBuf,
    pub secure_path: Vec<PathBuf>,
    pub home: PathBuf,
}

impl Policy {
    pub fn production() -> Policy {
        Policy {
            trusted_uid: 0,
            trust_root: PathBuf::from("/"),
            config_path: PathBuf::from(CONFIG_PATH),
            secure_path: SECURE_PATH.iter().map(PathBuf::from).collect(),
            home: PathBuf::from("/root"),
        }
    }
}

/// Facts about the caller, read once from the environment sudo left us.
#[derive(Debug, Clone, Default)]
pub struct Context {
    pub cwd: PathBuf,
    /// `SUDO_USER`, if it is a plausible user name. Shown to the human as unverified.
    pub invoker: Option<String>,
    pub hostname: String,
    pub lang: Option<String>,
    pub term: Option<String>,
}

fn all_of(s: &str, extra: &[char], max: usize) -> bool {
    !s.is_empty()
        && s.len() <= max
        && s.chars()
            .all(|c| c.is_ascii_alphanumeric() || extra.contains(&c))
}

pub fn valid_invoker(s: &str) -> bool {
    let first = s.chars().next();
    s.len() <= 32
        && matches!(first, Some('a'..='z' | '_'))
        && s.chars()
            .all(|c| matches!(c, 'a'..='z' | '0'..='9' | '_' | '-'))
}

impl Context {
    /// Build from an environment lookup, the working directory and the hostname.
    pub fn from_env(get: impl Fn(&str) -> Option<String>, cwd: PathBuf, hostname: &str) -> Context {
        let host: String = hostname
            .chars()
            .filter(|c| c.is_ascii_alphanumeric() || *c == '.' || *c == '-')
            .take(60)
            .collect();
        Context {
            cwd,
            invoker: get("SUDO_USER").filter(|u| valid_invoker(u)),
            hostname: if host.is_empty() {
                "unknown".into()
            } else {
                host
            },
            lang: get("LANG").filter(|v| all_of(v, &['_', '.', '@', '-'], 40)),
            term: get("TERM").filter(|v| all_of(v, &['.', '_', '+', '-'], 40)),
        }
    }
}

/// A failure: what to print and which code to exit with.
#[derive(Debug, PartialEq, Eq)]
pub struct Failure {
    pub code: i32,
    pub message: String,
}

fn fail(code: i32, message: impl Into<String>) -> Failure {
    Failure {
        code,
        message: message.into(),
    }
}

/// Everything needed to start the approved command.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct Plan {
    /// The file executed (symlinks resolved, trusted).
    pub program: PathBuf,
    /// argv[0]: the same real path the human saw.
    pub arg0: String,
    pub args: Vec<String>,
    pub env: Vec<(String, String)>,
}

/// The only environment the command gets.
pub fn child_env(policy: &Policy, ctx: &Context) -> Vec<(String, String)> {
    let path = policy
        .secure_path
        .iter()
        .map(|p| p.display().to_string())
        .collect::<Vec<_>>()
        .join(":");
    let mut env = vec![
        ("PATH".to_string(), path),
        ("HOME".to_string(), policy.home.display().to_string()),
        ("USER".to_string(), "root".to_string()),
        ("LOGNAME".to_string(), "root".to_string()),
        (
            "LANG".to_string(),
            ctx.lang.clone().unwrap_or_else(|| "C".to_string()),
        ),
    ];
    if let Some(t) = &ctx.term {
        env.push(("TERM".to_string(), t.clone()));
    }
    if let Some(u) = &ctx.invoker {
        env.push(("SUDO_USER".to_string(), u.clone()));
    }
    env
}

fn resolve_command(
    policy: &Policy,
    argv0: &str,
    ctx: &Context,
) -> Result<resolve::Resolved, Failure> {
    resolve::resolve(
        argv0,
        &ctx.cwd,
        &policy.secure_path,
        policy.trusted_uid,
        &policy.trust_root,
    )
    .map_err(|m| fail(exit::REFUSED_LOCALLY, m))
}

/// The arguments to show and run: an interpreter's script files must be ones the agent cannot rewrite, and
/// each is replaced by its resolved real path so a symlink cannot show one file and run another (see
/// `scriptcheck`).
fn checked_args(
    policy: &Policy,
    resolved: &resolve::Resolved,
    args: &[String],
    ctx: &Context,
) -> Result<Vec<String>, Failure> {
    let replace = scriptcheck::check(
        &[&resolved.shown, &resolved.real],
        args,
        &ctx.cwd,
        policy.trusted_uid,
        &policy.trust_root,
    )
    .map_err(|m| fail(exit::REFUSED_LOCALLY, m))?;
    let mut out = args.to_vec();
    for (i, real) in replace {
        out[i] = real;
    }
    Ok(out)
}

/// Which programs the admin lets the helper run, from `mode` and `allow` in the root-only config.
#[derive(Debug, Clone, PartialEq, Eq)]
pub enum Access {
    /// Any program (every other check still applies). Must be written explicitly: `"mode": "allow_all"`.
    AllowAll,
    /// Only these absolute paths, each of which must already be a real path (see `validate_entries`) and is
    /// compared with the resolved real file exactly. The default, and with no `allow` list that is nothing at all.
    Only(Vec<PathBuf>),
}

/// Read `mode` (`allowlist`, the default, or `allow_all`) and `allow` (absolute program paths) from the config
/// text. Anything else is an error, so a typo cannot turn into a different policy.
pub fn parse_access(text: &str) -> Result<Access, String> {
    let v: serde_json::Value =
        serde_json::from_str(text).map_err(|_| "config is not valid JSON".to_string())?;
    match v.get("mode") {
        None => {}
        Some(m) if m == "allowlist" => {}
        Some(m) if m == "allow_all" => return Ok(Access::AllowAll),
        Some(_) => return Err("\"mode\" must be \"allowlist\" or \"allow_all\"".into()),
    }
    let bad = || "\"allow\" must be a list of absolute program paths".to_string();
    let mut paths = Vec::new();
    if let Some(list) = v.get("allow") {
        for item in list.as_array().ok_or_else(bad)? {
            let p = item
                .as_str()
                .filter(|p| p.starts_with('/') && !p.contains('\0'))
                .ok_or_else(bad)?;
            paths.push(PathBuf::from(p));
        }
    }
    Ok(Access::Only(paths))
}

/// Every entry that exists must be its own canonical path. A symlinked entry would silently allow whatever it
/// points to: allowing `/usr/bin/id` when that is a link to `/bin/busybox` would allow every busybox applet, since
/// the helper runs the real file. Making the admin write the real path makes the list say what it allows. An
/// entry that does not exist (yet) is kept, and simply matches nothing.
pub fn validate_entries(access: &Access) -> Result<(), String> {
    if let Access::Only(list) = access {
        for p in list {
            if let Ok(real) = std::fs::canonicalize(p) {
                if &real != p {
                    return Err(format!(
                        "\"allow\" entry {} is not a real path: it resolves to {}; list {} (what is allowed is the file that runs, and a multi-call program such as busybox allows all of its applets)",
                        p.display(),
                        real.display(),
                        real.display()
                    ));
                }
            }
        }
    }
    Ok(())
}

/// `Ok` if the admin allows running `real` (the resolved program).
pub fn check_allowed(
    access: &Access,
    real: &std::path::Path,
    config_path: &std::path::Path,
) -> Result<(), String> {
    match access {
        Access::AllowAll => Ok(()),
        Access::Only(list) => {
            if list.iter().any(|p| p == real) {
                Ok(())
            } else {
                Err(format!(
                    "{} is not on the allow-list; an admin can add it to \"allow\" in {} (or set \"mode\": \"allow_all\")",
                    real.display(),
                    config_path.display()
                ))
            }
        }
    }
}

fn load_config(policy: &Policy) -> Result<(Config, Access), Failure> {
    let path = std::fs::canonicalize(&policy.config_path).map_err(|e| {
        fail(
            exit::REFUSED_LOCALLY,
            format!("{}: {e}", policy.config_path.display()),
        )
    })?;
    trust::check_chain(&path, policy.trusted_uid, Kind::Secret, &policy.trust_root)
        .map_err(|m| fail(exit::REFUSED_LOCALLY, m))?;
    let text = std::fs::read_to_string(&path)
        .map_err(|e| fail(exit::REFUSED_LOCALLY, format!("{}: {e}", path.display())))?;
    let refuse = |m: String| fail(exit::REFUSED_LOCALLY, format!("{}: {m}", path.display()));
    Ok((Config::parse(&text).map_err(refuse)?, {
        let access = parse_access(&text).map_err(refuse)?;
        validate_entries(&access).map_err(refuse)?;
        access
    }))
}

pub const USAGE: &str = "usage: asb-root-exec [--ticket TICKET] -- COMMAND [ARGS...]";

/// What `asb-root-exec --version` prints. `asb sudo` runs that (as the agent, without sudo) and passes `--ticket`
/// only to a helper whose answer names `tickets`: an older helper refuses the option.
pub const VERSION_LINE: &str = concat!("asb-root-exec ", env!("CARGO_PKG_VERSION"), " (tickets)");

/// What the helper's requests send. The broker reads `asb-root-exec/<version>` as a sudo helper's own version
/// (shown as such on the Clients tab and never compared with the newest `asb`): it is not an `asb` client.
pub const USER_AGENT: &str = concat!(
    "asb-root-exec/",
    env!("CARGO_PKG_VERSION"),
    " (+https://github.com/rgregg/agent-secret-broker)"
);

/// An optional leading `--ticket TICKET` -> (the ticket, the rest). The ticket comes from the agent's own `asb` and
/// only lets that agent's client follow the request in its audit view, so a wrong one costs nothing; a malformed one
/// is still a usage error, so a typo is not silently dropped.
fn split_ticket(args: &[String]) -> Result<(Option<String>, &[String]), Failure> {
    match args {
        [flag, t, rest @ ..] if flag == "--ticket" => {
            if asb_proto::valid_ticket(t) {
                Ok((Some(t.clone()), rest))
            } else {
                Err(fail(exit::USAGE, "--ticket: not a ticket"))
            }
        }
        [flag, ..] if flag == "--ticket" => Err(fail(exit::USAGE, USAGE)),
        _ => Ok((None, args)),
    }
}

/// Check, ask the broker, and return what to run. `args` is everything after the program name and
/// must start with `--` (after an optional `--ticket TICKET`). `note` receives progress lines.
pub fn prepare(
    policy: &Policy,
    args: &[String],
    ctx: &Context,
    note: impl FnMut(&str),
) -> Result<Plan, Failure> {
    let (ticket, args) = split_ticket(args)?;
    let (dashes, command) = args.split_first().ok_or_else(|| fail(exit::USAGE, USAGE))?;
    if dashes != "--" || command.is_empty() {
        return Err(fail(exit::USAGE, USAGE));
    }
    let (cfg, access) = load_config(policy)?;
    let cwd = ctx
        .cwd
        .to_str()
        .filter(|c| c.starts_with('/'))
        .ok_or_else(|| {
            fail(
                exit::REFUSED_LOCALLY,
                "the working directory is not a plain absolute path",
            )
        })?
        .to_string();

    // Resolve first, so the human is shown the file that will run: the real path, symlinks followed.
    // Showing the name that was typed or found would let a link planted somewhere the agent can write
    // (`~/ls` -> `/bin/rm`) pass for something else. The same path is the process's argv[0].
    let resolved = resolve_command(policy, &command[0], ctx)?;
    check_allowed(&access, &resolved.real, &policy.config_path)
        .map_err(|m| fail(exit::REFUSED_LOCALLY, m))?;
    let shown = resolved
        .real
        .to_str()
        .ok_or_else(|| fail(exit::REFUSED_LOCALLY, "the command path is not valid UTF-8"))?
        .to_string();
    let args = checked_args(policy, &resolved, &command[1..], ctx)?;
    let mut argv = vec![shown.clone()];
    argv.extend(args.iter().cloned());

    let source: String = format!(
        "{}@{}",
        ctx.invoker.as_deref().unwrap_or("root"),
        ctx.hostname
    )
    .chars()
    .take(80)
    .collect();
    let mut request = SudoRequest::new(argv.clone(), Some(cwd), ctx.invoker.clone(), source);
    request.ticket = ticket;
    request.check().map_err(|m| fail(exit::USAGE, m))?;

    Client::with_user_agent(cfg, USER_AGENT)
        .approve_sudo(&request, note)
        .map_err(|e| fail(e.exit_code(), clean(&e.to_string(), 200)))?;

    // The human may have taken minutes. Run only the file they approved: look again.
    let again = resolve_command(policy, &command[0], ctx)?;
    if again != resolved {
        return Err(fail(
            exit::REFUSED_LOCALLY,
            "the command changed while waiting for approval",
        ));
    }
    if checked_args(policy, &resolved, &command[1..], ctx)? != args {
        return Err(fail(
            exit::REFUSED_LOCALLY,
            "a script changed while waiting for approval",
        ));
    }
    Ok(Plan {
        program: resolved.real,
        arg0: shown,
        args,
        env: child_env(policy, ctx),
    })
}

/// The process to start for a plan: the resolved file, the shown argv[0], a cleared environment.
///
/// No `current_dir`: the command inherits the working directory this process already has, which is the
/// directory the human was shown (sudo preserves the caller's). Changing directory by path after the
/// approval would let the agent swap what that path means while the human decides.
pub fn build_command(plan: &Plan) -> Command {
    let mut c = Command::new(&plan.program);
    c.arg0(&plan.arg0)
        .args(&plan.args)
        .env_clear()
        .envs(plan.env.iter().cloned());
    c
}

/// Replace this process with the command. Only returns on failure.
pub fn exec(plan: &Plan) -> std::io::Error {
    build_command(plan).exec()
}
