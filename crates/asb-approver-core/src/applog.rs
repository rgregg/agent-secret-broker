//! The app's own log: one line per thing worth knowing when an approval prompt went missing (the feed lost or
//! regained the broker, sign-in state, a banner posted or replaced, a display ack that failed). It lives in
//! `$XDG_STATE_HOME/asb-approver/approver.log` (`~/.local/state/asb-approver/approver.log`), is capped at
//! `MAX_BYTES` (the full file moves to `approver.log.1`), and never holds a token or a request's details:
//! callers log ids, outcomes and error kinds only. Still, ids and approval times are nobody else's business:
//! the directory is created 0700 and the file 0600.

use std::fs::{self, OpenOptions};
use std::io::Write;
use std::os::unix::fs::{DirBuilderExt, OpenOptionsExt};
use std::path::{Path, PathBuf};
use std::sync::Mutex;

pub const MAX_BYTES: u64 = 512 * 1024;
const MAX_LINE: usize = 500;

pub struct AppLog {
    path: Option<PathBuf>,
    lock: Mutex<()>,
}

impl AppLog {
    /// The log in the default place, or one that writes nothing when there is no home directory.
    pub fn open_default() -> AppLog {
        AppLog::at(default_dir().map(|d| d.join("approver.log")))
    }

    pub fn at(path: Option<PathBuf>) -> AppLog {
        AppLog {
            path,
            lock: Mutex::new(()),
        }
    }

    pub fn path(&self) -> Option<&Path> {
        self.path.as_deref()
    }

    /// Appends `<UTC time> <message>`; control characters become spaces and long lines are cut. Never fails:
    /// a log that cannot be written is skipped.
    pub fn line(&self, message: &str) {
        let Some(path) = &self.path else { return };
        let _g = self.lock.lock().unwrap_or_else(|e| e.into_inner());
        let mut text: String = message
            .chars()
            .map(|c| if c.is_control() { ' ' } else { c })
            .take(MAX_LINE)
            .collect();
        text.insert_str(0, &format!("{} ", utc_now()));
        text.push('\n');
        if let Some(dir) = path.parent() {
            let _ = fs::DirBuilder::new()
                .recursive(true)
                .mode(0o700)
                .create(dir);
        }
        if fs::metadata(path).map(|m| m.len()).unwrap_or(0) + text.len() as u64 > MAX_BYTES {
            let _ = fs::rename(path, path.with_extension("log.1"));
        }
        if let Ok(mut f) = OpenOptions::new()
            .create(true)
            .append(true)
            .mode(0o600)
            .open(path)
        {
            let _ = f.write_all(text.as_bytes());
        }
    }
}

fn default_dir() -> Option<PathBuf> {
    let state = std::env::var_os("XDG_STATE_HOME")
        .map(PathBuf::from)
        .filter(|p| p.is_absolute())
        .or_else(|| std::env::var_os("HOME").map(|h| PathBuf::from(h).join(".local/state")))?;
    Some(state.join("asb-approver"))
}

/// `2026-12-17T21:04:05Z`.
fn utc_now() -> String {
    let secs = std::time::SystemTime::now()
        .duration_since(std::time::UNIX_EPOCH)
        .map(|d| d.as_secs() as i64)
        .unwrap_or(0);
    utc(secs)
}

fn utc(secs: i64) -> String {
    let (days, rem) = (secs.div_euclid(86400), secs.rem_euclid(86400));
    // civil from days (Howard Hinnant)
    let z = days + 719_468;
    let era = z.div_euclid(146_097);
    let doe = z - era * 146_097;
    let yoe = (doe - doe / 1460 + doe / 36524 - doe / 146_096) / 365;
    let doy = doe - (365 * yoe + yoe / 4 - yoe / 100);
    let mp = (5 * doy + 2) / 153;
    let d = doy - (153 * mp + 2) / 5 + 1;
    let m = if mp < 10 { mp + 3 } else { mp - 9 };
    let y = yoe + era * 400 + i64::from(m <= 2);
    format!(
        "{y:04}-{m:02}-{d:02}T{:02}:{:02}:{:02}Z",
        rem / 3600,
        rem % 3600 / 60,
        rem % 60
    )
}

#[cfg(test)]
mod tests {
    use super::*;

    fn temp_dir(name: &str) -> PathBuf {
        let d = std::env::temp_dir().join(format!("asb-applog-{}-{name}", std::process::id()));
        let _ = fs::remove_dir_all(&d);
        d
    }

    #[test]
    fn writes_lines_with_a_time_and_no_control_characters() {
        let d = temp_dir("lines");
        let log = AppLog::at(Some(d.join("sub/approver.log")));
        log.line("feed: broker unreachable\nforged line");
        log.line(&"x".repeat(2000));
        let text = fs::read_to_string(d.join("sub/approver.log")).unwrap();
        let lines: Vec<&str> = text.lines().collect();
        assert_eq!(lines.len(), 2);
        assert!(
            lines[0].ends_with("Z feed: broker unreachable forged line"),
            "{}",
            lines[0]
        );
        assert!(lines[1].len() < MAX_LINE + 30);
        use std::os::unix::fs::PermissionsExt;
        let mode = |p: &Path| fs::metadata(p).unwrap().permissions().mode() & 0o777;
        assert_eq!(mode(&d.join("sub/approver.log")), 0o600);
        assert_eq!(mode(&d.join("sub")), 0o700);
        let _ = fs::remove_dir_all(&d);
    }

    #[test]
    fn rotates_at_the_cap() {
        let d = temp_dir("rotate");
        let p = d.join("approver.log");
        let log = AppLog::at(Some(p.clone()));
        let chunk = "y".repeat(400);
        for _ in 0..(MAX_BYTES as usize / 400 + 10) {
            log.line(&chunk);
        }
        assert!(fs::metadata(&p).unwrap().len() <= MAX_BYTES);
        assert!(p.with_extension("log.1").exists());
        let _ = fs::remove_dir_all(&d);
    }

    #[test]
    fn no_path_writes_nothing() {
        AppLog::at(None).line("nothing");
    }

    #[test]
    fn utc_formats() {
        assert_eq!(utc(0), "1970-01-01T00:00:00Z");
        assert_eq!(utc(1_700_000_000), "2023-11-14T22:13:20Z");
        assert_eq!(utc(1_709_210_096), "2024-02-29T12:34:56Z");
    }
}
