//! Client for the broker's HTTP API: the config file, calls, and waiting for a human.
//!
//! Fails closed. The only way `approve_sudo` returns `Ok` is a poll that says `approved` AND
//! carries `"approved": true`; an unreachable broker, a refusal, a denial, an expiry, an
//! unexpected status or a malformed answer are all errors.

use asb_proto::{exit, Created, Polled, Status, SudoRequest};
use std::collections::HashMap;
use std::io::Read;
use std::time::{Duration, Instant};

#[cfg(feature = "mock")]
pub mod mock;

/// How long one poll may hold open on the broker (`?wait=`), and the HTTP timeout around it.
const POLL_WAIT_S: u64 = 25;
const POLL_TIMEOUT: Duration = Duration::from_secs(40);
const CALL_TIMEOUT: Duration = Duration::from_secs(40);
/// Slack after the request's own expiry before we give up waiting.
const EXPIRY_SLACK_S: i64 = 15;
/// Consecutive failed polls tolerated (a flaky network must not waste a human's approval).
const POLL_RETRIES: u32 = 3;

#[derive(Debug, Clone, PartialEq, Eq)]
pub struct Config {
    pub url: String,
    pub key: String,
}

impl Config {
    /// Parse `{"url": "https://...", "key": "..."}`. The key is never part of an error message.
    pub fn parse(text: &str) -> Result<Config, String> {
        let v: serde_json::Value =
            serde_json::from_str(text).map_err(|_| "config is not valid JSON".to_string())?;
        let field = |k: &str| {
            v.get(k)
                .and_then(|x| x.as_str())
                .filter(|s| !s.is_empty())
                .map(str::to_string)
        };
        let url = field("url").ok_or("config needs a \"url\"")?;
        let key = field("key").ok_or("config needs a \"key\"")?;
        if !(url.starts_with("https://") || url.starts_with("http://")) {
            return Err("config url must start with https:// (or http:// for a local test)".into());
        }
        Ok(Config {
            url: url.trim_end_matches('/').to_string(),
            key,
        })
    }
}

#[derive(Debug, PartialEq, Eq)]
pub enum Error {
    /// The broker could not be reached.
    Unreachable(String),
    /// The broker answered with an error status; `message` is its (cleaned) text.
    Refused {
        status: u16,
        message: String,
    },
    /// The broker said something this client does not accept; treated as a refusal.
    Protocol(String),
    Denied,
    Expired,
    Failed(String),
}

impl Error {
    pub fn exit_code(&self) -> i32 {
        match self {
            Error::Denied => exit::DENIED,
            Error::Expired => exit::EXPIRED,
            _ => exit::BROKER,
        }
    }
}

impl std::fmt::Display for Error {
    fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        match self {
            Error::Unreachable(m) => write!(f, "cannot reach broker: {m}"),
            Error::Refused { status, message } => write!(f, "broker refused ({status}): {message}"),
            Error::Protocol(m) => write!(f, "unexpected answer from broker: {m}"),
            Error::Denied => write!(f, "denied"),
            Error::Expired => write!(f, "expired before anyone answered"),
            Error::Failed(m) => write!(f, "failed: {m}"),
        }
    }
}

impl std::error::Error for Error {}

/// Text from the network, made safe to print on a terminal: control characters become `?`, and it
/// is cut to `max` characters.
pub fn clean(text: &str, max: usize) -> String {
    text.chars()
        .take(max)
        .map(|c| if c.is_control() { '?' } else { c })
        .collect()
}

/// What `Client::stream_get` returns: the HTTP status, the response headers by lowercased name, the body reader.
pub type Streamed = (u16, HashMap<String, String>, Box<dyn Read + Send>);

pub struct Client {
    cfg: Config,
    agent: ureq::Agent,
    user_agent: String,
}

impl Client {
    pub fn new(cfg: Config) -> Client {
        Self::with_user_agent(
            cfg,
            concat!(
                "asb-client/",
                env!("CARGO_PKG_VERSION"),
                " (+https://github.com/rgregg/agent-secret-broker)"
            ),
        )
    }

    /// A client that names itself `user_agent` (the `asb` command does, as the Python one always has).
    pub fn with_user_agent(cfg: Config, user_agent: &str) -> Client {
        // No redirects: the key header must only ever go to the configured broker.
        let agent = ureq::AgentBuilder::new()
            .redirects(0)
            .user_agent(user_agent)
            .build();
        Client {
            cfg,
            agent,
            user_agent: user_agent.to_string(),
        }
    }

    /// A streaming GET: `(HTTP status, response headers by lowercased name, body reader)`, whatever the status.
    /// `timeout` bounds the connect and EACH read or write, not the whole transfer, so a long body can take as
    /// long as it keeps moving. Only a transport failure before the status line is an `Err`.
    ///
    /// The reader ends with `Ok(0)` both at a clean chunked end and when the connection closes in the middle of
    /// a chunk's data (ureq 2 cannot tell them apart; a cut at a chunk boundary is an I/O error). A caller that
    /// must know the body is whole has to confirm it some other way (`asb http -o` asks the broker).
    pub fn stream_get(
        &self,
        path: &str,
        headers: &[(&str, &str)],
        timeout: Duration,
    ) -> Result<Streamed, Error> {
        let agent = ureq::AgentBuilder::new()
            .redirects(0)
            .user_agent(&self.user_agent)
            .timeout_connect(timeout)
            .timeout_read(timeout)
            .timeout_write(timeout)
            .build();
        let url = format!("{}{}", self.cfg.url, path);
        let mut req = agent.get(&url).set("X-Client-Key", &self.cfg.key);
        for (k, v) in headers {
            req = req.set(k, v);
        }
        let resp = match req.call() {
            Ok(resp) => resp,
            Err(ureq::Error::Status(_, resp)) => resp,
            Err(ureq::Error::Transport(t)) => {
                return Err(Error::Unreachable(clean(&t.to_string(), 160)))
            }
        };
        let code = resp.status();
        let mut out = HashMap::new();
        for name in resp.headers_names() {
            if let Some(v) = resp.header(&name) {
                out.insert(name.to_ascii_lowercase(), v.to_string());
            }
        }
        Ok((code, out, Box::new(resp.into_reader())))
    }

    fn call(
        &self,
        method: &str,
        path: &str,
        body: Option<&str>,
        timeout: Duration,
    ) -> Result<(u16, String), Error> {
        self.call_reason(method, path, body, timeout)
            .map(|(code, text, _)| (code, text))
    }

    /// Like `call`, and also the HTTP reason phrase of the answer ("Forbidden", "Not Found", ...).
    fn call_reason(
        &self,
        method: &str,
        path: &str,
        body: Option<&str>,
        timeout: Duration,
    ) -> Result<(u16, String, String), Error> {
        let url = format!("{}{}", self.cfg.url, path);
        let req = self
            .agent
            .request(method, &url)
            .timeout(timeout)
            .set("X-Client-Key", &self.cfg.key)
            .set("Content-Type", "application/json");
        let out = match body {
            Some(b) => req.send_string(b),
            None => req.call(),
        };
        match out {
            Ok(resp) => {
                let (code, reason) = (resp.status(), resp.status_text().to_string());
                let text = resp
                    .into_string()
                    .map_err(|e| Error::Protocol(clean(&e.to_string(), 120)))?;
                Ok((code, text, reason))
            }
            Err(ureq::Error::Status(code, resp)) => {
                let reason = resp.status_text().to_string();
                Ok((code, resp.into_string().unwrap_or_default(), reason))
            }
            Err(ureq::Error::Transport(t)) => Err(Error::Unreachable(clean(&t.to_string(), 160))),
        }
    }

    /// One JSON call, for the CLI: `(HTTP status, parsed body)`. A GET when `body` is `None`, else a POST of it.
    /// An error status whose body is not JSON becomes `{"error": <reason phrase>}`, as the Python client does; a
    /// 2xx whose body is not JSON is a protocol error. `Error::Unreachable` means the broker could not be reached.
    pub fn json(
        &self,
        path: &str,
        body: Option<&serde_json::Value>,
        timeout: Duration,
    ) -> Result<(u16, serde_json::Value), Error> {
        let text = body.map(|b| b.to_string());
        let method = if body.is_some() { "POST" } else { "GET" };
        let (code, text, reason) = self.call_reason(method, path, text.as_deref(), timeout)?;
        match serde_json::from_str(&text) {
            Ok(v) => Ok((code, v)),
            Err(_) if code >= 400 => Ok((code, serde_json::json!({ "error": reason }))),
            Err(_) => Err(Error::Protocol("the broker's answer was not JSON".into())),
        }
    }

    fn refusal(code: u16, body: &str) -> Error {
        let msg = serde_json::from_str::<serde_json::Value>(body)
            .ok()
            .and_then(|v| {
                v.get("error")
                    .and_then(|e| e.as_str())
                    .map(|s| clean(s, 160))
            })
            .unwrap_or_else(|| "no reason given".into());
        Error::Refused {
            status: code,
            message: msg,
        }
    }

    /// Create a `sudo` request.
    pub fn create_sudo(&self, req: &SudoRequest) -> Result<Created, Error> {
        let body = serde_json::to_string(req).map_err(|e| Error::Protocol(e.to_string()))?;
        let (code, text) = self.call("POST", "/v1/requests", Some(&body), CALL_TIMEOUT)?;
        if code != 202 {
            return Err(Self::refusal(code, &text));
        }
        let created: Created =
            serde_json::from_str(&text).map_err(|_| Error::Protocol("bad create answer".into()))?;
        let id_ok = !created.id.is_empty()
            && created.id.len() <= 64
            && created
                .id
                .chars()
                .all(|c| c.is_ascii_alphanumeric() || c == '-' || c == '_');
        if !id_ok {
            return Err(Error::Protocol("bad request id".into()));
        }
        Ok(created)
    }

    /// Create a `sudo` request and wait for the human. `Ok(())` only on a clean approval.
    /// `note` gets progress lines for the caller to show.
    pub fn approve_sudo(&self, req: &SudoRequest, mut note: impl FnMut(&str)) -> Result<(), Error> {
        let created = self.create_sudo(req)?;
        match Status::parse(&created.status) {
            // An approval can land before the create call has returned (a fast approver, a busy broker), so the
            // answer may already say `deciding` or `approved`. The approval itself is only delivered by a poll,
            // so go and collect it.
            Status::Pending | Status::Deciding | Status::Approved => {}
            Status::Denied => return Err(Error::Denied),
            Status::Expired => return Err(Error::Expired),
            Status::Failed => {
                return Err(Error::Failed(clean(
                    created.error.as_deref().unwrap_or("failed"),
                    160,
                )))
            }
            Status::Released | Status::Unknown => {
                return Err(Error::Protocol(format!(
                    "unexpected status {} for a new request",
                    clean(&created.status, 40)
                )))
            }
        }
        note(&waiting_note(&created.id, created.expires_in));
        let deadline = Instant::now()
            + Duration::from_secs((created.expires_in.max(0) + EXPIRY_SLACK_S) as u64);
        let path = format!("/v1/requests/{}?wait={}", created.id, POLL_WAIT_S);
        let mut failures = 0;
        while Instant::now() < deadline {
            let (code, text) = match self.call("GET", &path, None, POLL_TIMEOUT) {
                Ok(r) => r,
                Err(e) => {
                    failures += 1;
                    if failures > POLL_RETRIES {
                        return Err(e);
                    }
                    std::thread::sleep(Duration::from_secs(2));
                    continue;
                }
            };
            if code != 200 {
                return Err(Self::refusal(code, &text));
            }
            failures = 0;
            let polled: Polled = serde_json::from_str(&text)
                .map_err(|_| Error::Protocol("bad poll answer".into()))?;
            match Status::parse(&polled.status) {
                Status::Pending | Status::Deciding => continue,
                Status::Approved if polled.approved => return Ok(()),
                Status::Approved => {
                    return Err(Error::Protocol("approved without an approval".into()))
                }
                Status::Denied => return Err(Error::Denied),
                Status::Expired => return Err(Error::Expired),
                Status::Failed => {
                    return Err(Error::Failed(clean(
                        polled.error.as_deref().unwrap_or("failed"),
                        160,
                    )))
                }
                Status::Released => {
                    return Err(Error::Protocol(
                        "this approval was already collected".into(),
                    ))
                }
                Status::Unknown => {
                    return Err(Error::Protocol(format!(
                        "unknown status {}",
                        clean(&polled.status, 40)
                    )))
                }
            }
        }
        Err(Error::Expired)
    }
}

/// The line shown while a root command waits for the human: the request id (to look it up in `asb audit`) and how
/// long it can wait. Never "phone": the human may answer in an approver app, on the approval page or from a push.
pub fn waiting_note(id: &str, expires_in: i64) -> String {
    let mins = (expires_in.max(0) + 59) / 60;
    format!(
        "waiting for your approval of request {} (expires in {} min; nothing runs unless it is approved; `asb audit --request {}` shows it)...",
        clean(id, 64),
        mins,
        clean(id, 64)
    )
}

/// The most of an anonymous reply that is read (the Python client's discovery cap): a longer body is cut there and so
/// fails to parse.
const ANONYMOUS_MAX_REPLY: u64 = 256 * 1024;

fn read_capped(resp: ureq::Response) -> std::io::Result<String> {
    let mut buf = Vec::new();
    resp.into_reader()
        .take(ANONYMOUS_MAX_REPLY)
        .read_to_end(&mut buf)?;
    String::from_utf8(buf).map_err(|_| std::io::Error::from(std::io::ErrorKind::InvalidData))
}

/// An unauthenticated JSON call, for enrollment (which happens before the client has a key). `Err` is the CLASS of a
/// network failure and never its text: the secret is not involved, but the Python client reports class only. An
/// error status with a body that is not a JSON object gives an empty object.
pub fn anonymous_json(
    base: &str,
    user_agent: &str,
    path: &str,
    body: Option<&serde_json::Value>,
    timeout: Duration,
) -> Result<(u16, serde_json::Value), String> {
    let agent = ureq::AgentBuilder::new()
        .redirects(0)
        .user_agent(user_agent)
        .build();
    let url = format!("{base}{path}");
    let req = agent
        .request(if body.is_some() { "POST" } else { "GET" }, &url)
        .timeout(timeout)
        .set("Accept", "application/json");
    let out = match body {
        Some(b) => req
            .set("Content-Type", "application/json")
            .send_string(&b.to_string()),
        None => req.call(),
    };
    match out {
        Ok(resp) if (200..300).contains(&resp.status()) => {
            let code = resp.status();
            let text = read_capped(resp).map_err(|_| "OSError".to_string())?;
            serde_json::from_str(&text)
                .map(|v| (code, v))
                .map_err(|_| "JSONDecodeError".to_string())
        }
        // a redirect (never followed) is an error status like any other, as in Python's urllib
        Ok(resp) | Err(ureq::Error::Status(_, resp)) => {
            let code = resp.status();
            let v = read_capped(resp)
                .ok()
                .and_then(|t| serde_json::from_str::<serde_json::Value>(&t).ok());
            Ok((
                code,
                v.filter(|v| v.is_object())
                    .unwrap_or_else(|| serde_json::json!({})),
            ))
        }
        Err(ureq::Error::Transport(_)) => Err("URLError".to_string()),
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn config_parses_and_never_echoes_the_key() {
        let c = Config::parse(r#"{"url":"https://asb.example/","key":"asbc1_SECRET"}"#).unwrap();
        assert_eq!(c.url, "https://asb.example");
        for bad in [
            r#"{"url":"https://x"}"#,
            r#"{"key":"k"}"#,
            r#"{"url":"ftp://x","key":"asbc1_SECRET"}"#,
            "nope",
        ] {
            let e = Config::parse(bad).unwrap_err();
            assert!(!e.contains("asbc1_SECRET"), "{e}");
        }
    }

    /// One canned HTTP/1.1 answer on a local socket; the URL to fetch it.
    fn serve_once(head: &'static [u8], body: &'static [u8]) -> String {
        use std::io::Write;
        let l = std::net::TcpListener::bind("127.0.0.1:0").unwrap();
        let addr = l.local_addr().unwrap();
        std::thread::spawn(move || {
            let (mut s, _) = l.accept().unwrap();
            let mut buf = [0u8; 4096];
            let _ = s.read(&mut buf);
            s.write_all(head).unwrap();
            s.write_all(body).unwrap();
        });
        format!("http://{addr}")
    }

    fn fetch(
        head: &'static [u8],
        body: &'static [u8],
    ) -> (u16, HashMap<String, String>, std::io::Result<Vec<u8>>) {
        let base = serve_once(head, body);
        let c = Client::new(Config {
            url: base,
            key: "asbc1_TEST-KEY-123456".into(),
        });
        let (code, hdrs, mut r) = c
            .stream_get(
                "/body",
                &[("X-Asb-Ticket", "TICKET-123456")],
                Duration::from_secs(5),
            )
            .unwrap();
        let mut out = Vec::new();
        let res = r.read_to_end(&mut out).map(|_| out);
        (code, hdrs, res)
    }

    const CHUNKED: &[u8] = b"HTTP/1.1 200 OK\r\nTransfer-Encoding: chunked\r\nConnection: close\r\nX-Asb-Upstream-Status: 201\r\n\r\n";

    #[test]
    fn stream_get_reads_a_clean_chunked_body_and_its_headers() {
        let (code, hdrs, body) = fetch(CHUNKED, b"5\r\nhello\r\n6\r\n world\r\n0\r\n\r\n");
        assert_eq!(code, 200);
        assert_eq!(
            hdrs.get("x-asb-upstream-status").map(String::as_str),
            Some("201")
        );
        assert_eq!(body.unwrap(), b"hello world");
    }

    #[test]
    fn stream_get_cut_at_a_chunk_boundary_is_an_io_error() {
        // the relay's own aborts: whole chunks, then the connection closes without the terminator
        let (_, _, body) = fetch(CHUNKED, b"5\r\nhello\r\n");
        assert!(body.is_err());
    }

    #[test]
    fn stream_get_cut_inside_a_chunk_reads_as_a_clean_end() {
        // Pinned on purpose: ureq 2 reports this cut as EOF. `asb http -o` therefore never trusts EOF alone and
        // renames only when the broker says `complete` with the exact byte count. If ureq starts reporting it,
        // this test fails and the doc comment on stream_get can be tightened.
        let (_, _, body) = fetch(CHUNKED, b"a\r\nhello");
        assert_eq!(body.unwrap(), b"hello");
    }

    #[test]
    fn stream_get_returns_an_error_status_with_its_body() {
        let (code, _, body) = fetch(
            b"HTTP/1.1 413 Payload Too Large\r\nContent-Type: application/json\r\nContent-Length: 22\r\nConnection: close\r\n\r\n",
            b"{\"error\": \"too_large\"}",
        );
        assert_eq!(code, 413);
        assert_eq!(body.unwrap(), b"{\"error\": \"too_large\"}");
    }

    #[test]
    fn stream_get_accepts_a_32k_header_line() {
        // X-Asb-Upstream-Headers is capped at 32 KiB; ureq's own limit is 100 KiB per header field
        let head: &'static [u8] = Box::leak(
            format!(
                "HTTP/1.1 200 OK\r\nTransfer-Encoding: chunked\r\nX-Asb-Upstream-Headers: {}\r\n\r\n",
                "a".repeat(32768)
            )
            .into_bytes()
            .into_boxed_slice(),
        );
        let (code, hdrs, body) = fetch(head, b"0\r\n\r\n");
        assert_eq!(code, 200);
        assert_eq!(hdrs["x-asb-upstream-headers"].len(), 32768);
        assert_eq!(body.unwrap(), b"");
    }

    #[test]
    fn clean_strips_terminal_control_characters() {
        assert_eq!(clean("ok\x1b[31mred\nline", 100), "ok?[31mred?line");
        assert_eq!(clean("abcdef", 3), "abc");
    }
}
