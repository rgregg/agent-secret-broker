//! The one place that touches the network, behind a trait so tests can answer without a server.

use std::io::Read;
use std::sync::{Arc, Mutex};
use std::time::Duration;

/// Response bodies larger than this are cut (the broker's pages are far smaller).
const MAX_BODY: u64 = 4 * 1024 * 1024;

#[derive(Debug, Clone, PartialEq)]
pub struct Request {
    pub method: &'static str,
    pub url: String,
    pub headers: Vec<(String, String)>,
    pub body: Option<Vec<u8>>,
    pub timeout: Duration,
}

impl Request {
    pub fn new(method: &'static str, url: impl Into<String>) -> Request {
        Request {
            method,
            url: url.into(),
            headers: vec![("Accept".into(), "application/json".into())],
            body: None,
            timeout: Duration::from_secs(30),
        }
    }

    pub fn header(mut self, name: &str, value: &str) -> Request {
        self.headers.push((name.into(), value.into()));
        self
    }

    pub fn body(mut self, content_type: &str, body: Vec<u8>) -> Request {
        self.headers
            .push(("Content-Type".into(), content_type.into()));
        self.body = Some(body);
        self
    }

    pub fn timeout(mut self, t: Duration) -> Request {
        self.timeout = t;
        self
    }

    pub fn header_value(&self, name: &str) -> Option<&str> {
        self.headers
            .iter()
            .find(|(k, _)| k.eq_ignore_ascii_case(name))
            .map(|(_, v)| v.as_str())
    }
}

#[derive(Debug, Clone, PartialEq, Default)]
pub struct Response {
    pub status: u16,
    pub headers: Vec<(String, String)>,
    pub body: Vec<u8>,
}

impl Response {
    pub fn header(&self, name: &str) -> Option<&str> {
        self.headers
            .iter()
            .find(|(k, _)| k.eq_ignore_ascii_case(name))
            .map(|(_, v)| v.as_str())
    }

    pub fn ok(&self) -> bool {
        (200..300).contains(&self.status)
    }
}

/// The server could not be reached. Carries no detail on purpose: nothing from the network reaches the UI.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub struct NetError;

pub trait Transport: Send + Sync {
    fn send(&self, req: &Request) -> Result<Response, NetError>;
}

/// `ureq` with the workspace's TLS (rustls). Redirects are not followed: every call to the broker carries the
/// approver's token, and a redirect means a sign-in proxy or the wrong URL anyway.
pub struct UreqTransport {
    agent: ureq::Agent,
}

impl UreqTransport {
    pub fn new() -> UreqTransport {
        let agent = ureq::AgentBuilder::new()
            .redirects(0)
            .timeout_connect(Duration::from_secs(15))
            .user_agent(concat!("asb-approver/", env!("CARGO_PKG_VERSION")))
            .build();
        UreqTransport { agent }
    }
}

impl Default for UreqTransport {
    fn default() -> Self {
        UreqTransport::new()
    }
}

fn convert(resp: ureq::Response) -> Response {
    let status = resp.status();
    let headers = resp
        .headers_names()
        .into_iter()
        .filter_map(|n| resp.header(&n).map(|v| (n.clone(), v.to_string())))
        .collect();
    let mut body = Vec::new();
    let _ = resp.into_reader().take(MAX_BODY).read_to_end(&mut body);
    Response {
        status,
        headers,
        body,
    }
}

impl Transport for UreqTransport {
    fn send(&self, req: &Request) -> Result<Response, NetError> {
        let mut r = self
            .agent
            .request(req.method, &req.url)
            .timeout(req.timeout);
        for (k, v) in &req.headers {
            r = r.set(k, v);
        }
        let result = match &req.body {
            Some(b) => r.send_bytes(b),
            None => r.call(),
        };
        match result {
            Ok(resp) => Ok(convert(resp)),
            Err(ureq::Error::Status(_, resp)) => Ok(convert(resp)),
            Err(ureq::Error::Transport(_)) => Err(NetError),
        }
    }
}

/// A scripted transport for tests: answers come from a closure, and every request is recorded.
pub struct FakeTransport {
    #[allow(clippy::type_complexity)]
    handler: Box<dyn Fn(&Request) -> Result<Response, NetError> + Send + Sync>,
    pub seen: Mutex<Vec<Request>>,
}

impl FakeTransport {
    pub fn new(
        handler: impl Fn(&Request) -> Result<Response, NetError> + Send + Sync + 'static,
    ) -> Arc<FakeTransport> {
        Arc::new(FakeTransport {
            handler: Box::new(handler),
            seen: Mutex::new(Vec::new()),
        })
    }

    pub fn requests(&self) -> Vec<Request> {
        self.seen.lock().unwrap().clone()
    }
}

impl Transport for FakeTransport {
    fn send(&self, req: &Request) -> Result<Response, NetError> {
        self.seen.lock().unwrap().push(req.clone());
        (self.handler)(req)
    }
}

/// A JSON answer, for tests.
pub fn json(status: u16, body: &str) -> Result<Response, NetError> {
    Ok(Response {
        status,
        headers: vec![],
        body: body.as_bytes().to_vec(),
    })
}

/// Percent-encodes everything but RFC 3986 unreserved characters (form and query values).
pub fn form_escape(s: &str) -> String {
    let mut out = String::with_capacity(s.len());
    for b in s.bytes() {
        if b.is_ascii_alphanumeric() || matches!(b, b'-' | b'.' | b'_' | b'~') {
            out.push(b as char);
        } else {
            out.push_str(&format!("%{b:02X}"));
        }
    }
    out
}

/// `application/x-www-form-urlencoded` from pairs, escaped with `form_escape`.
pub fn form(pairs: &[(&str, &str)]) -> Vec<u8> {
    pairs
        .iter()
        .map(|(k, v)| format!("{}={}", form_escape(k), form_escape(v)))
        .collect::<Vec<_>>()
        .join("&")
        .into_bytes()
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn form_escape_keeps_only_unreserved() {
        assert_eq!(
            form_escape("a b+c/d=e&f~g.h_i-j"),
            "a%20b%2Bc%2Fd%3De%26f~g.h_i-j"
        );
        assert_eq!(form_escape("é"), "%C3%A9");
    }
}
