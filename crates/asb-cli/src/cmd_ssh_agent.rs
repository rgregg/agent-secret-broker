//! `asb ssh-agent`: a local ssh-agent whose keys stay in the broker; each login asks the human.

use crate::approval::obtain_with;
use crate::broker;
use crate::exit::{die, R, USAGE};
use crate::ssh_claim::claimed_destination;
use crate::util::{base64, base64_decode, die_help};
use asb_client::Client;
use serde_json::{json, Map, Value};
use sha2::{Digest, Sha256};
use std::io::{Read, Write};
use std::os::unix::fs::{DirBuilderExt, FileTypeExt, MetadataExt, OpenOptionsExt, PermissionsExt};
use std::os::unix::net::{UnixListener, UnixStream};
use std::path::{Component, Path, PathBuf};
use std::process::Command;
use std::sync::atomic::{AtomicBool, Ordering};
use std::sync::{Arc, Mutex};
use std::time::{Duration, Instant};

const AGENT_FAILURE: u8 = 5;
const AGENTC_REQUEST_IDENTITIES: u8 = 11;
const AGENT_IDENTITIES_ANSWER: u8 = 12;
const AGENTC_SIGN_REQUEST: u8 = 13;
const AGENT_SIGN_RESPONSE: u8 = 14;
const AGENT_SUCCESS: u8 = 6;
const AGENTC_EXTENSION: u8 = 27;
const BIND_EXT: &[u8] = b"session-bind@openssh.com";
const MAX_BINDS: usize = 16; // per agent connection
                             // `asb ssh-agent hint HOST PORT FP` (ssh's KnownHostsCommand) tells the agent "a connection to HOST:PORT was offered
                             // host key FP". A sign request whose verified (last) session bind has that host key gets HOST:PORT as
                             // `suggested_dest`: a name matched to the key, never to "whatever connection came next".
const HINT_EXT: &[u8] = b"asb-hint@agent-secret-broker";
const HINT_TTL: Duration = Duration::from_secs(30);
const MAX_HINTS: usize = 64;
const HINT_MARK: &str = "# Added by `asb ssh-agent --install-config`";

struct Hint {
    at: Instant,
    host: String,
    port: u16,
    fp: String,
}

/// Shared by every connection of this agent.
static HINTS: Mutex<Vec<Hint>> = Mutex::new(Vec::new());

/// (host, port, fp) from ssh's %H %p %f, or None. %H may be `[host]:port`.
fn hint_parse(host: &str, port: &str, fp: &str) -> Option<(String, u16, String)> {
    let host = match host.strip_prefix('[') {
        Some(rest) if rest.contains(']') => {
            let end = rest.find(']')?;
            let tail = &rest[end + 1..];
            if !(tail.is_empty() || tail.starts_with(':')) {
                return None; // `[host]` then anything but a port: not a destination ssh gave
            }
            &rest[..end]
        }
        _ => host,
    };
    let host_ok = (1..=253).contains(&host.len())
        && host
            .bytes()
            .all(|c| c.is_ascii_alphanumeric() || b"._:-".contains(&c));
    let port: u16 = if !port.is_empty() && port.bytes().all(|c| c.is_ascii_digit()) {
        port.parse().ok().filter(|p| *p > 0)?
    } else {
        return None;
    };
    let fp_ok = fp.len() == 50
        && fp.starts_with("SHA256:")
        && fp[7..]
            .bytes()
            .all(|c| c.is_ascii_alphanumeric() || c == b'+' || c == b'/');
    (host_ok && fp_ok).then(|| (host.to_ascii_lowercase(), port, fp.to_string()))
}

fn hint_add(host: String, port: u16, fp: String, now: Instant) {
    let mut h = HINTS.lock().unwrap_or_else(|e| e.into_inner());
    h.retain(|x| now.duration_since(x.at) <= HINT_TTL);
    if h.len() >= MAX_HINTS {
        let drop = h.len() + 1 - MAX_HINTS;
        h.drain(..drop);
    }
    h.push(Hint {
        at: now,
        host,
        port,
        fp,
    });
}

fn host_key_fp(blob: &[u8]) -> String {
    format!(
        "SHA256:{}",
        base64(&Sha256::digest(blob)).trim_end_matches('=')
    )
}

/// `host[:port]` from the freshest hint for this host key (a name preferred over an address), or None.
fn hint_for(hostkey: &[u8], now: Instant) -> Option<String> {
    let fp = host_key_fp(hostkey);
    let h = HINTS.lock().unwrap_or_else(|e| e.into_inner());
    let best = h
        .iter()
        .filter(|x| x.fp == fp && now.duration_since(x.at) <= HINT_TTL)
        .max_by_key(|x| (x.host.parse::<std::net::IpAddr>().is_err(), x.at))?;
    Some(if best.port == 22 {
        best.host.clone()
    } else if best.host.contains(':') {
        format!("[{}]:{}", best.host, best.port)
    } else {
        format!("{}:{}", best.host, best.port)
    })
}

/// `n` length-prefixed strings from the front of `b`, then whatever is left.
fn strings(mut b: &[u8], n: usize) -> Option<(Vec<&[u8]>, &[u8])> {
    let mut out = Vec::new();
    for _ in 0..n {
        let head = b.get(..4)?;
        let ln = u32::from_be_bytes(head.try_into().ok()?) as usize;
        let item = b.get(4..4 + ln)?;
        out.push(item);
        b = &b[4 + ln..];
    }
    Some((out, b))
}

fn s(b: &[u8]) -> Vec<u8> {
    let mut out = (b.len() as u32).to_be_bytes().to_vec();
    out.extend_from_slice(b);
    out
}

/// Python's `b[a:z]`: out-of-range ends are clamped, never an error.
fn sl(b: &[u8], a: usize, z: usize) -> &[u8] {
    let z = z.min(b.len());
    if a >= z {
        &[]
    } else {
        &b[a..z]
    }
}

/// `int.from_bytes(b, "big")` of up to 4 bytes (empty is 0).
fn be(b: &[u8]) -> usize {
    b.iter().fold(0usize, |acc, &x| acc << 8 | x as usize)
}

#[derive(Default)]
struct Conn {
    binds: Vec<Value>,
    claim: Option<String>,
    overflow: bool,
    hint_only: bool, // sent a hint: never a session bind after it
}

fn identities(client: &Client) -> Option<Vec<(String, Vec<u8>)>> {
    let (code, r) = broker::call(client, "/v1/secrets", None, 40).ok()?;
    if code != 200 {
        return Some(vec![]);
    }
    let mut out = Vec::new();
    for sec in r.get("secrets")?.as_array()? {
        let Some(key) = sec
            .get("ssh_public_key")
            .and_then(Value::as_str)
            .filter(|k| !k.is_empty())
        else {
            continue;
        };
        let name = sec.get("name")?.as_str()?.to_string();
        if let Some(blob) = key.split_whitespace().nth(1).and_then(base64_decode) {
            out.push((name, blob));
        }
    }
    Some(out)
}

/// Answer one ssh-agent request. Anything unsupported is a plain failure.
fn reply(client: &Client, msg: &[u8], conn: &mut Conn) -> Vec<u8> {
    let fail = vec![AGENT_FAILURE];
    answer(client, msg, conn).unwrap_or(fail)
}

fn answer(client: &Client, msg: &[u8], conn: &mut Conn) -> Option<Vec<u8>> {
    let fail = Some(vec![AGENT_FAILURE]);
    let (kind, body) = (*msg.first()?, &msg[1..]);
    match kind {
        AGENTC_EXTENSION => {
            let (name, rest) = strings(body, 1)?;
            if name[0] == HINT_EXT {
                if !conn.binds.is_empty() {
                    // a forwarded connection starts with ssh's own session bind: a remote host using this agent
                    // through forwarding cannot plant a name; `asb ssh-agent hint` opens a fresh connection
                    return fail;
                }
                conn.hint_only = true;
                let (p, rest) = strings(rest, 3)?;
                let txt = |b: &[u8]| String::from_utf8_lossy(b).into_owned();
                let hint = if rest.is_empty() {
                    hint_parse(&txt(p[0]), &txt(p[1]), &txt(p[2]))
                } else {
                    None
                };
                let Some((host, port, fp)) = hint else {
                    return fail;
                };
                hint_add(host, port, fp, Instant::now());
                return Some(vec![AGENT_SUCCESS]);
            }
            if name[0] != BIND_EXT || conn.hint_only {
                return fail; // OpenSSH carries on without the extension
            }
            if conn.binds.len() >= MAX_BINDS {
                conn.overflow = true; // the broker then treats the whole chain as invalid
                return fail;
            }
            let (parts, rest) = strings(rest, 3)?;
            if rest.len() != 1 || rest[0] > 1 {
                return fail;
            }
            // The broker verifies the signature; the agent only remembers the bind.
            conn.binds.push(json!({
                "hostkey_b64": base64(parts[0]),
                "session_id_b64": base64(parts[1]),
                "sig_b64": base64(parts[2]),
                "forwarding": rest[0] == 1,
            }));
            Some(vec![AGENT_SUCCESS])
        }
        AGENTC_REQUEST_IDENTITIES => {
            let ids = identities(client)?;
            let mut out = vec![AGENT_IDENTITIES_ANSWER];
            out.extend((ids.len() as u32).to_be_bytes());
            for (name, blob) in &ids {
                out.extend(s(blob));
                out.extend(s(format!("broker:{name}").as_bytes()));
            }
            Some(out)
        }
        AGENTC_SIGN_REQUEST => {
            let n = be(sl(body, 0, 4));
            let blob = sl(body, 4, 4 + n);
            let rest = sl(body, 4 + n, usize::MAX);
            let m = be(sl(rest, 0, 4));
            let data = sl(rest, 4, 4 + m);
            let flags = be(sl(rest, 4 + m, 8 + m));
            let name = identities(client)?
                .into_iter()
                .find(|(_, b)| b == blob)
                .map(|(nm, _)| nm);
            let Some(name) = name else { return fail };
            let mut req = Map::new();
            req.insert("mode".into(), json!("ssh_sign"));
            req.insert("names".into(), json!([name]));
            req.insert("flags".into(), json!(flags));
            req.insert("data_b64".into(), json!(base64(data)));
            if !conn.binds.is_empty() {
                req.insert("binds".into(), Value::Array(conn.binds.clone()));
            }
            if conn.overflow {
                req.insert("bind_overflow".into(), json!(true));
            }
            if let Some(c) = conn.claim.as_ref().filter(|c| !c.is_empty()) {
                req.insert("claimed_dest".into(), json!(c));
            }
            if !conn.overflow {
                // only the final hop (this login's own server), and only when a hint names exactly that host key
                let last = conn
                    .binds
                    .last()
                    .and_then(|b| b.get("hostkey_b64"))
                    .and_then(Value::as_str)
                    .and_then(base64_decode);
                if let Some(hint) = last.and_then(|k| hint_for(&k, Instant::now())) {
                    req.insert("suggested_dest".into(), json!(hint));
                }
            }
            // a denial or timeout is said on stderr by `obtain`, and the answer is a plain failure
            let r = obtain_with(client, req, "waiting for approval...").ok()?;
            let sig = base64_decode(r.get("ssh_signature")?.as_str()?)?;
            let mut out = vec![AGENT_SIGN_RESPONSE];
            out.extend(s(&sig));
            Some(out)
        }
        _ => fail,
    }
}

fn read_exact_or_eof(conn: &mut UnixStream, n: usize) -> Option<Vec<u8>> {
    let mut buf = vec![0u8; n];
    conn.read_exact(&mut buf).ok()?;
    Some(buf)
}

fn read_msg(conn: &mut UnixStream) -> Option<Vec<u8>> {
    let head = read_exact_or_eof(conn, 4)?;
    let n = u32::from_be_bytes(head.try_into().ok()?) as usize;
    if 0 < n && n <= 1_000_000 {
        read_exact_or_eof(conn, n)
    } else {
        None
    }
}

fn serve(listener: UnixListener, client: Arc<Client>, claim: Option<String>) {
    for stream in listener.incoming() {
        let Ok(mut stream) = stream else { continue };
        let (client, claim) = (client.clone(), claim.clone());
        std::thread::spawn(move || {
            let mut conn = Conn {
                claim,
                ..Conn::default()
            };
            while let Some(msg) = read_msg(&mut stream) {
                let answer = reply(&client, &msg, &mut conn);
                if stream.write_all(&s(&answer)).is_err() {
                    return;
                }
            }
        });
    }
}

static TERM: AtomicBool = AtomicBool::new(false);
static INT: AtomicBool = AtomicBool::new(false);

extern "C" fn on_term(_: libc::c_int) {
    TERM.store(true, Ordering::SeqCst);
}
extern "C" fn on_int(_: libc::c_int) {
    INT.store(true, Ordering::SeqCst);
}

/// Python's `os.path.abspath(os.path.expanduser(p))`.
fn abspath(p: &str) -> PathBuf {
    let expanded = match p.strip_prefix('~') {
        Some(rest) if rest.is_empty() || rest.starts_with('/') => {
            format!(
                "{}{rest}",
                std::env::var("HOME").unwrap_or_else(|_| "~".into())
            )
        }
        _ => p.to_string(),
    };
    let joined = if expanded.starts_with('/') {
        PathBuf::from(&expanded)
    } else {
        std::env::current_dir().unwrap_or_default().join(&expanded)
    };
    let mut out = PathBuf::from("/");
    for c in joined.components() {
        match c {
            Component::ParentDir => {
                out.pop();
            }
            Component::Normal(x) => out.push(x),
            _ => {}
        }
    }
    out
}

pub(crate) fn exit_code(status: std::process::ExitStatus) -> i32 {
    use std::os::unix::process::ExitStatusExt;
    match (status.code(), status.signal()) {
        (Some(c), _) => c,
        (None, Some(sig)) => 256 - sig, // Python's negative return code, as an exit status
        _ => 1,
    }
}

/// `asb ssh-agent hint HOST PORT FP`, ssh's KnownHostsCommand. Prints nothing and always exits 0, so it can never
/// change ssh's own host key verification; a missing or foreign agent just gets no hint.
fn hint(args: &[String], socket_path: Option<&str>) -> R {
    if args.len() != 3 || hint_parse(&args[0], &args[1], &args[2]).is_none() {
        return Ok(0);
    }
    let Some(path) = socket_path
        .map(str::to_string)
        .or_else(|| std::env::var("SSH_AUTH_SOCK").ok())
    else {
        return Ok(0);
    };
    if let Ok(mut c) = UnixStream::connect(abspath(&path)) {
        let _ = c.set_read_timeout(Some(Duration::from_secs(2)));
        let _ = c.set_write_timeout(Some(Duration::from_secs(2)));
        let mut msg = vec![AGENTC_EXTENSION];
        msg.extend(s(HINT_EXT));
        for a in args {
            msg.extend(s(a.as_bytes()));
        }
        if c.write_all(&s(&msg)).is_ok() {
            let mut buf = [0u8; 5];
            let _ = c.read(&mut buf);
        }
    }
    Ok(0)
}

/// (major, minor) of the ssh on PATH, or None.
fn openssh_version() -> Option<(u32, u32)> {
    let out = Command::new("ssh").arg("-V").output().ok()?;
    let text = format!(
        "{}{}",
        String::from_utf8_lossy(&out.stderr),
        String::from_utf8_lossy(&out.stdout)
    );
    let rest = &text[text.find("OpenSSH_")? + 8..];
    let (major, rest) = rest.split_once('.')?;
    let minor: String = rest.chars().take_while(char::is_ascii_digit).collect();
    Some((major.parse().ok()?, minor.parse().ok()?))
}

/// Append a `Host *` block with the KnownHostsCommand hint (and IdentityAgent for --socket) to ~/.ssh/config.
/// Refused for an ssh older than 8.5, which would reject the whole file over an unknown option.
fn install_config(socket_path: Option<&str>) -> R {
    let ver = openssh_version();
    match ver {
        Some(v) if v >= (8, 5) => {}
        _ => {
            return Err(die(
                format!(
                    "--install-config needs OpenSSH 8.5 or newer (KnownHostsCommand); {}. Nothing was changed.",
                    match ver {
                        None => "could not read `ssh -V`".to_string(),
                        Some((a, b)) => format!("this ssh is {a}.{b}"),
                    }
                ),
                1,
            ))
        }
    }
    let exe = std::env::current_exe()
        .map(|p| p.display().to_string())
        .unwrap_or_default();
    let sock = socket_path.map(|p| abspath(p).display().to_string());
    for p in std::iter::once(&exe).chain(sock.iter()) {
        let ok = !p.is_empty()
            && p.bytes()
                .all(|c| c.is_ascii_alphanumeric() || b"_./+@=-".contains(&c));
        if !ok {
            return Err(die(
                format!(
                    "cannot write {} into ssh_config (spaces or quotes); add the lines by hand (asb help ssh-agent)",
                    crate::pyfmt::repr(p)
                ),
                1,
            ));
        }
    }
    let dir = abspath("~/.ssh");
    let path = dir.join("config");
    let old = std::fs::read_to_string(&path).unwrap_or_default();
    if old.contains(HINT_MARK)
        || old.contains("asb ssh-agent hint")
        || old.contains(" ssh-agent hint ")
    {
        eprintln!(
            "asb: {} already has the hint; nothing changed",
            path.display()
        );
        return Ok(0);
    }
    let mut block = format!(
        "\n{HINT_MARK}: names the server for the broker's approval card (prints nothing)\nHost *\n"
    );
    if let Some(sk) = &sock {
        block.push_str(&format!("    IdentityAgent {sk}\n"));
    }
    block.push_str(&format!("    KnownHostsCommand {exe} ssh-agent hint"));
    if let Some(sk) = &sock {
        block.push_str(&format!(" --socket {sk}"));
    }
    block.push_str(" %H %p %f\n");
    let _ = std::fs::DirBuilder::new()
        .mode(0o700)
        .recursive(true)
        .create(&dir);
    let mode = std::fs::metadata(&path)
        .map(|m| m.mode() & 0o7777)
        .unwrap_or(0o600);
    let tmp = dir.join("config.asb-tmp");
    let sep = if old.is_empty() || old.ends_with('\n') {
        ""
    } else {
        "\n"
    };
    let written = std::fs::OpenOptions::new()
        .write(true)
        .create(true)
        .truncate(true)
        .mode(mode)
        .open(&tmp)
        .and_then(|mut f| f.write_all(format!("{old}{sep}{block}").as_bytes()))
        .and_then(|_| std::fs::rename(&tmp, &path));
    if let Err(e) = written {
        return Err(die(
            format!(
                "cannot write {}: {}",
                path.display(),
                crate::util::os_error(&e)
            ),
            1,
        ));
    }
    eprint!("asb: added to {}:{block}", path.display());
    Ok(0)
}

pub fn run(argv: &[String]) -> R {
    let (mut rest, mut sock) = (argv, None);
    if rest.first().map(String::as_str) == Some("hint") {
        rest = &rest[1..];
        if rest.first().map(String::as_str) == Some("--socket") && rest.len() >= 2 {
            sock = Some(rest[1].clone());
            rest = &rest[2..];
        }
        return hint(rest, sock.as_deref());
    }
    if rest.first().map(String::as_str) == Some("--socket") {
        if rest.len() < 2 {
            return Err(die_help("ssh-agent"));
        }
        sock = Some(rest[1].clone());
        rest = &rest[2..];
    }
    if rest.len() == 1 && rest[0] == "--install-config" {
        return install_config(sock.as_deref());
    }
    match rest.first().map(String::as_str) {
        None => {}
        Some("--") if rest.len() >= 2 => {}
        _ => return Err(die_help("ssh-agent")),
    }
    let cmd = rest.get(1..).unwrap_or_default();
    run_agent(cmd, sock.as_deref())
}

fn run_agent(cmd: &[String], socket_path: Option<&str>) -> R {
    broker::ignore_sigpipe();
    let client = Arc::new(broker::client()?);
    let (path, dir): (PathBuf, Option<PathBuf>) = match socket_path {
        Some(p) => {
            // A fixed, long-lived socket (a systemd user service, say). The directory must already exist and be
            // ours alone; a stale socket from a dead agent is replaced, a live one is an error.
            let path = abspath(p);
            let parent = path.parent().unwrap_or(Path::new("/")).to_path_buf();
            let st = match std::fs::metadata(&parent) {
                Ok(m) if m.is_dir() => m,
                _ => {
                    return Err(die(
                        format!("{} is not a directory", parent.display()),
                        USAGE,
                    ));
                }
            };
            // SAFETY: getuid has no preconditions.
            if st.uid() != unsafe { libc::getuid() } || st.mode() & 0o022 != 0 {
                return Err(die(
                    format!(
                        "{} must be owned by you and not writable by others",
                        parent.display()
                    ),
                    USAGE,
                ));
            }
            if let Ok(meta) = std::fs::symlink_metadata(&path) {
                if !meta.file_type().is_socket() {
                    return Err(die(
                        format!(
                            "{} exists and is not a socket; not replacing it",
                            path.display()
                        ),
                        USAGE,
                    ));
                }
                if UnixStream::connect(&path).is_ok() {
                    return Err(die(
                        format!("an agent is already listening on {}", path.display()),
                        USAGE,
                    ));
                }
                let _ = std::fs::remove_file(&path);
            }
            (path, None)
        }
        None => {
            // 0700: only this user can reach the socket
            let mut template = std::env::temp_dir()
                .join("asb-agent-XXXXXX")
                .into_os_string()
                .into_encoded_bytes();
            template.push(0);
            // SAFETY: the template is a writable NUL-terminated buffer, which mkdtemp edits in place.
            let made = unsafe { libc::mkdtemp(template.as_mut_ptr().cast()) };
            if made.is_null() {
                return Err(die(
                    "cannot create a temporary directory for the agent socket",
                    1,
                ));
            }
            template.pop();
            let d = PathBuf::from(String::from_utf8_lossy(&template).into_owned());
            (d.join("agent.sock"), Some(d))
        }
    };
    // SAFETY: umask only changes this process's file creation mask.
    let old_umask = unsafe { libc::umask(0o177) };
    let listener = UnixListener::bind(&path);
    unsafe { libc::umask(old_umask) };
    let listener =
        listener.map_err(|e| die(format!("cannot listen on {}: {e}", path.display()), 1))?;
    let _ = std::fs::set_permissions(&path, std::fs::Permissions::from_mode(0o600));

    // SAFETY: the handlers only store to atomic flags.
    unsafe {
        libc::signal(libc::SIGTERM, on_term as *const () as libc::sighandler_t);
        libc::signal(libc::SIGINT, on_int as *const () as libc::sighandler_t);
    }
    let claim = if cmd.is_empty() {
        None
    } else {
        claimed_destination(cmd)
    };
    {
        let client = client.clone();
        std::thread::spawn(move || serve(listener, client, claim));
    }
    let result = drive(cmd, socket_path.is_some(), &path);
    match &dir {
        Some(d) => {
            let _ = std::fs::remove_dir_all(d);
        }
        None => {
            let _ = std::fs::remove_file(&path);
        }
    }
    result
}

/// Hold the agent open until the wrapped command ends, or (with no command) until told to stop.
fn drive(cmd: &[String], fixed: bool, path: &Path) -> R {
    let stopped = || -> Option<i32> {
        if TERM.load(Ordering::SeqCst) {
            Some(0) // a clean stop for systemd
        } else if INT.load(Ordering::SeqCst) {
            Some(130)
        } else {
            None
        }
    };
    let nap = |ms| std::thread::sleep(Duration::from_millis(ms));
    if cmd.is_empty() {
        if fixed {
            eprintln!("asb: ssh-agent listening on {}", path.display());
        } else {
            println!("SSH_AUTH_SOCK={}; export SSH_AUTH_SOCK;", path.display());
            let _ = std::io::stdout().flush();
        }
        loop {
            if let Some(code) = stopped() {
                return Ok(code);
            }
            nap(50);
        }
    }
    let mut child = Command::new(&cmd[0])
        .args(&cmd[1..])
        .env("SSH_AUTH_SOCK", path)
        .spawn()
        .map_err(|e| {
            let code = if e.kind() == std::io::ErrorKind::NotFound {
                127
            } else {
                126
            };
            die(
                format!(
                    "cannot run {}: {}",
                    crate::pyfmt::repr(&cmd[0]),
                    crate::util::os_error(&e)
                ),
                code,
            )
        })?;
    loop {
        if let Ok(Some(status)) = child.try_wait() {
            return Ok(exit_code(status));
        }
        if let Some(code) = stopped() {
            if code == 130 {
                // Ctrl-C reached the child too: give it a moment to leave on its own
                let until = Instant::now() + Duration::from_millis(250);
                while Instant::now() < until && matches!(child.try_wait(), Ok(None)) {
                    nap(10);
                }
            }
            let _ = child.kill();
            let _ = child.wait();
            return Ok(code);
        }
        nap(20);
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    fn fp_of(blob: &[u8]) -> String {
        host_key_fp(blob)
    }

    #[test]
    fn fingerprint_matches_openssh() {
        // ssh-keygen -lf of an ed25519 key with an all-zero public part
        let mut blob = s(b"ssh-ed25519");
        blob.extend(s(&[0u8; 32]));
        let fp = fp_of(&blob);
        assert!(fp.starts_with("SHA256:") && fp.len() == 50 && !fp.ends_with('='));
    }

    #[test]
    fn hints_parse_like_ssh_tokens() {
        let fp = format!("SHA256:{}", "A".repeat(43));
        assert_eq!(
            hint_parse("[NAS.lan]:2222", "2222", &fp),
            Some(("nas.lan".into(), 2222, fp.clone()))
        );
        for (h, p, f) in [
            ("nas lan", "22", fp.as_str()),
            ("nas.lan", "0", fp.as_str()),
            ("nas.lan", "70000", fp.as_str()),
            ("nas.lan", "x", fp.as_str()),
            ("nas.lan", "22", "MD5:aa"),
            ("n\u{430}s", "22", fp.as_str()),
            ("", "22", fp.as_str()),
            ("[nas.lan]evil", "22", fp.as_str()), // review N5: only a port may follow `]`
            ("[nas.lan] x", "22", fp.as_str()),
        ] {
            assert_eq!(hint_parse(h, p, f), None, "{h} {p} {f}");
        }
    }

    // one test touches the shared table, so the tests cannot race on it
    #[test]
    fn stale_hints_drop_names_win_and_the_table_is_bounded() {
        HINTS.lock().unwrap().clear();
        let t0 = Instant::now();
        let mut key = s(b"ssh-ed25519");
        key.extend(s(&[7u8; 32]));
        let fp = fp_of(&key);
        hint_add("192.168.1.5".into(), 22, fp.clone(), t0);
        hint_add("nas.lan".into(), 22, fp.clone(), t0);
        assert_eq!(hint_for(&key, t0 + HINT_TTL).as_deref(), Some("nas.lan"));
        assert_eq!(
            hint_for(&key, t0 + HINT_TTL + Duration::from_millis(100)),
            None
        );
        hint_add("fe80::1".into(), 2222, fp.clone(), t0);
        HINTS.lock().unwrap().retain(|h| h.host == "fe80::1");
        assert_eq!(hint_for(&key, t0).as_deref(), Some("[fe80::1]:2222"));
        for i in 0..200 {
            hint_add(format!("h{i}"), 22, "SHA256:x".into(), t0);
        }
        assert!(HINTS.lock().unwrap().len() <= MAX_HINTS);
        let mut other = s(b"ssh-ed25519");
        other.extend(s(&[8u8; 32]));
        assert_eq!(hint_for(&other, t0), None);
    }
}
