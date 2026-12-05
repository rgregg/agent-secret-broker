//! "Is there a newer release?" The app installs nothing itself: updates arrive through apt (the signed
//! repository the release publishes), and this only tells the user one is waiting.

use crate::error::Error;
use crate::http::{Request, Transport};

/// The running version: the release tag without its `v`, set by CI (`ASB_APP_VERSION`); `0.0.0-dev` for local
/// and branch builds, which never check.
pub fn current_version() -> &'static str {
    option_env!("ASB_APP_VERSION")
        .filter(|v| !v.is_empty())
        .unwrap_or("0.0.0-dev")
}

pub fn is_dev(version: &str) -> bool {
    version.contains("-dev") || parse(version).is_none()
}

/// `1.2.3` (a leading `v` and anything after `-` or `+` ignored) as numbers.
pub fn parse(version: &str) -> Option<Vec<u64>> {
    let core = version.trim().trim_start_matches('v');
    let core = core.split(['-', '+', '~']).next()?;
    let parts: Option<Vec<u64>> = core.split('.').map(|p| p.parse().ok()).collect();
    parts.filter(|p| !p.is_empty() && p.len() <= 4)
}

/// Whether `latest` is newer than `current`.
pub fn is_newer(latest: &str, current: &str) -> bool {
    match (parse(latest), parse(current)) {
        (Some(mut l), Some(mut c)) => {
            let n = l.len().max(c.len());
            l.resize(n, 0);
            c.resize(n, 0);
            l > c
        }
        _ => false,
    }
}

/// The latest release's tag, from `GET https://api.github.com/repos/<repo>/releases/latest`.
pub fn latest_tag(repo: &str, transport: &dyn Transport) -> Result<String, Error> {
    let req = Request::new(
        "GET",
        format!("https://api.github.com/repos/{repo}/releases/latest"),
    )
    .header("Accept", "application/vnd.github+json");
    let resp = transport.send(&req).map_err(|_| Error::Network)?;
    if !resp.ok() {
        return Err(Error::Http(resp.status));
    }
    let v: serde_json::Value =
        serde_json::from_slice(&resp.body).map_err(|_| Error::InvalidResponse)?;
    let tag = v
        .get("tag_name")
        .and_then(|t| t.as_str())
        .ok_or(Error::InvalidResponse)?;
    if parse(tag).is_none() {
        return Err(Error::InvalidResponse);
    }
    Ok(tag.to_string())
}

#[cfg(test)]
mod tests {
    use super::*;
    use crate::http::{json, FakeTransport};

    #[test]
    fn version_comparison() {
        assert!(is_newer("v0.7.0", "0.6.2"));
        assert!(is_newer("0.6.10", "0.6.9"));
        assert!(is_newer("1.0", "0.9.9"));
        assert!(!is_newer("v0.6.2", "0.6.2"));
        assert!(!is_newer("0.6.1", "0.6.2"));
        assert!(!is_newer("garbage", "0.6.2"));
        assert!(is_dev("0.0.0-dev"));
        assert!(!is_dev("0.6.2"));
    }

    #[test]
    fn reads_the_latest_tag() {
        let t = FakeTransport::new(|_| json(200, r#"{"tag_name": "v0.7.0", "name": "x"}"#));
        assert_eq!(latest_tag("o/r", t.as_ref()), Ok("v0.7.0".into()));
        assert_eq!(
            t.requests()[0].url,
            "https://api.github.com/repos/o/r/releases/latest"
        );
        let t = FakeTransport::new(|_| json(200, r#"{"tag_name": "nightly"}"#));
        assert_eq!(latest_tag("o/r", t.as_ref()), Err(Error::InvalidResponse));
    }
}
