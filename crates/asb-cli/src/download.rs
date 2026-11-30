//! `asb http ... -o FILE`: stream an approved call's body from the broker's relay into FILE, never leaving a
//! partial one.
//!
//! The body goes to `.FILE.asb-XXXXXX` (mode 0600) beside FILE. EOF alone proves nothing: ureq reads a connection
//! cut in the middle of a chunk as a clean end. So after the stream ends, cleanly or not, the broker is asked how
//! the download ended (`download_outcome`), and the temporary file is fsynced and renamed over FILE only when it
//! says `complete` with exactly the number of bytes received. Anything else deletes it; FILE is untouched.

use crate::approval::session_die;
use crate::broker;
use crate::exit::{die, Die, BROKER, ENDED, HTTP_ERROR, R, REFUSED, USAGE};
use asb_client::Client;
use serde_json::Value;
use std::fs::{File, OpenOptions};
use std::io::{ErrorKind, Read, Write};
use std::os::unix::fs::OpenOptionsExt;
use std::path::{Path, PathBuf};
use std::time::Duration;

/// How long the relay may go quiet (connect, or one read) before the transfer is given up. The relay itself
/// gives up on a silent upstream after 30 s.
const READ_TIMEOUT: Duration = Duration::from_secs(90);
/// The result poll's long-poll for the recorded outcome.
const OUTCOME_WAIT_S: u64 = 10;
/// Result polls while the outcome is not yet recorded.
const OUTCOME_TRIES: usize = 3;
const BUF: usize = 65536;

/// The fixed text for a recorded outcome other than `complete` (labels are never printed as sent).
pub fn outcome_text(label: Option<&str>) -> &'static str {
    match label {
        Some("credential_in_response") => "the response contained the credential",
        Some("too_large") => "the response is larger than the broker's download limit",
        Some("upstream_error") => "the server's connection failed",
        Some("upstream_timeout") => "the server stopped sending",
        Some("revoked") => "access was revoked while it ran",
        Some("refused") => {
            "the broker refused the download (access ended or the request no longer matches)"
        }
        Some("encoded_response") => {
            "the server sent a compressed or encoded response the broker cannot check"
        }
        _ => "the transfer was interrupted",
    }
}

/// The exit for a JSON error the relay answered before any body byte, in the codes any call uses: a session that
/// ended or refused (`session_die`), a plan or client that ended at pickup (7), a plan request that no longer
/// matches (8). Anything else is Ok: the caller says what the broker recorded.
pub fn pickup_die(r: &Value) -> Result<(), Die> {
    session_die(r)?;
    match r.get("error").and_then(Value::as_str) {
        Some("release failed: plan or client ended") => Err(die(
            "the plan or this client ended before the download began",
            ENDED,
        )),
        Some("release failed: the request no longer matches the plan") => Err(die(
            "refused: the request no longer matches the plan",
            REFUSED,
        )),
        _ => Ok(()),
    }
}

/// `download_outcome` of a result poll: `(label, bytes)` when it is an object with a string label and an
/// unsigned byte count; anything else (null, a bare string, a bad count) is None.
pub fn parse_outcome(r: &Value) -> Option<(String, u64)> {
    let o = r.get("download_outcome")?.as_object()?;
    Some((
        o.get("outcome")?.as_str()?.to_string(),
        o.get("bytes")?.as_u64()?,
    ))
}

/// The one rule for keeping the body: the broker recorded `complete` with exactly `received` bytes.
pub fn is_whole(outcome: Option<&(String, u64)>, received: u64) -> bool {
    matches!(outcome, Some((label, n)) if label == "complete" && *n == received)
}

enum Sink {
    Stdout,
    File {
        dest: PathBuf,
        dir: PathBuf,
        base: String,
        /// Made by `open`, once the call is approved and the body is about to arrive.
        temp: Option<PathBuf>,
        file: Option<File>,
        kept: bool,
    },
}

/// Where the body goes. A file target creates its temporary file only when the body is about to arrive (so
/// nothing is on disk while a human is asked, when Ctrl+C would skip every cleanup), and deletes it when
/// dropped unless it was renamed over FILE, so every early return (a refusal, a denial, an abort) leaves
/// nothing behind.
pub struct Target {
    sink: Sink,
    shown: String,
}

impl Drop for Target {
    fn drop(&mut self) {
        if let Sink::File {
            temp, file, kept, ..
        } = &mut self.sink
        {
            file.take();
            if let (Some(t), false) = (temp.as_ref(), *kept) {
                let _ = std::fs::remove_file(t);
            }
        }
    }
}

/// `.BASE.asb-XXXXXX` beside FILE, created exclusively with mode 0600.
fn create_temp(dir: &Path, base: &str, shown: &str) -> Result<(PathBuf, File), Die> {
    for _ in 0..16 {
        let temp = dir.join(format!(".{base}.asb-{}", suffix()));
        match OpenOptions::new()
            .write(true)
            .create_new(true)
            .mode(0o600)
            .open(&temp)
        {
            Ok(file) => return Ok((temp, file)),
            Err(e) if e.kind() == ErrorKind::AlreadyExists => continue,
            Err(e) => return Err(die(format!("cannot write {shown}: {e}"), BROKER)),
        }
    }
    Err(die(
        format!("cannot write {shown}: no free temporary name"),
        BROKER,
    ))
}

/// Six characters for the temporary name, from the kernel's random source (the time and pid if it is missing).
fn suffix() -> String {
    const ALNUM: &[u8] = b"ABCDEFGHIJKLMNOPQRSTUVWXYZabcdefghijklmnopqrstuvwxyz0123456789";
    let mut raw = [0u8; 6];
    let ok = File::open("/dev/urandom")
        .and_then(|mut f| f.read_exact(&mut raw))
        .is_ok();
    if !ok {
        let t = std::time::SystemTime::now()
            .duration_since(std::time::UNIX_EPOCH)
            .map(|d| d.as_nanos())
            .unwrap_or(0)
            ^ ((std::process::id() as u128) << 64);
        for (i, b) in raw.iter_mut().enumerate() {
            *b = (t >> (i * 11)) as u8;
        }
    }
    raw.iter()
        .map(|b| ALNUM[*b as usize % ALNUM.len()] as char)
        .collect()
}

impl Target {
    /// `-o -` is stdout; anything else is a file name, checked now (not a directory, a directory that can be
    /// written) so a bad one fails before a human is asked. The temporary file itself is made by `open`.
    pub fn prepare(dest: &str) -> Result<Target, Die> {
        if dest == "-" {
            return Ok(Target {
                sink: Sink::Stdout,
                shown: "stdout".into(),
            });
        }
        let path = Path::new(dest);
        let base = match path.file_name().and_then(|b| b.to_str()) {
            Some(b) if !dest.ends_with('/') => b.to_string(),
            _ => return Err(die("-o needs a file name (or - for stdout)", USAGE)),
        };
        if path.is_dir() {
            // renaming a file over a directory can only fail, after the whole download: say so before any request
            return Err(die(
                format!("-o {dest} is a directory; give a file name (or - for stdout)"),
                USAGE,
            ));
        }
        let dir = match path.parent() {
            Some(p) if !p.as_os_str().is_empty() => p.to_path_buf(),
            _ => PathBuf::from("."),
        };
        // a probe made and removed at once: a directory that cannot be written fails before a human is asked
        let (probe, file) = create_temp(&dir, &base, dest)?;
        drop(file);
        let _ = std::fs::remove_file(&probe);
        Ok(Target {
            sink: Sink::File {
                dest: path.to_path_buf(),
                dir,
                base,
                temp: None,
                file: None,
                kept: false,
            },
            shown: dest.to_string(),
        })
    }

    /// Create the temporary file (mode 0600, a fresh name) the body is written to. Nothing for stdout.
    pub fn open(&mut self) -> Result<(), Die> {
        let shown = self.shown.clone();
        if let Sink::File {
            dir,
            base,
            temp,
            file,
            ..
        } = &mut self.sink
        {
            if temp.is_none() {
                let (t, f) = create_temp(dir, base, &shown)?;
                *temp = Some(t);
                *file = Some(f);
            }
        }
        Ok(())
    }

    fn is_stdout(&self) -> bool {
        matches!(self.sink, Sink::Stdout)
    }

    fn write(&mut self, data: &[u8]) -> std::io::Result<()> {
        match &mut self.sink {
            Sink::Stdout => std::io::stdout().lock().write_all(data),
            Sink::File { file, .. } => match file {
                Some(f) => f.write_all(data),
                None => Err(ErrorKind::BrokenPipe.into()),
            },
        }
    }

    /// The body is whole: flush it (fsync and rename for a file) and say where it went.
    fn commit(&mut self, n: u64) -> Result<(), Die> {
        let shown = self.shown.clone();
        let fail = |e: std::io::Error| die(format!("cannot write {shown}: {e}"), BROKER);
        match &mut self.sink {
            Sink::Stdout => std::io::stdout().lock().flush().map_err(fail)?,
            Sink::File {
                dest,
                temp,
                file,
                kept,
                ..
            } => {
                if let Some(f) = file.take() {
                    f.sync_all().map_err(fail)?;
                }
                let t = temp
                    .as_ref()
                    .ok_or_else(|| die(format!("cannot write {shown}: not opened"), BROKER))?;
                std::fs::rename(t, &*dest).map_err(fail)?;
                *kept = true;
                // the rename itself survives a crash once the directory is synced (best effort)
                if let Some(dir) = dest.parent().filter(|p| !p.as_os_str().is_empty()) {
                    let _ = File::open(dir).and_then(|d| d.sync_all());
                } else {
                    let _ = File::open(".").and_then(|d| d.sync_all());
                }
            }
        }
        eprintln!("asb: wrote {n} bytes to {}", self.shown);
        Ok(())
    }
}

/// How the broker recorded the download of `id` (the result poll long-polls while it runs). An answer whose
/// `download_outcome` is still null (the relay is finishing its bookkeeping) is asked again, up to
/// OUTCOME_TRIES polls. None when it cannot say: unreachable, never recorded, or an answer of the wrong shape.
fn ask_outcome(client: &Client, id: &str) -> Option<(String, u64)> {
    let path = format!("/v1/requests/{id}?wait={OUTCOME_WAIT_S}");
    for _ in 0..OUTCOME_TRIES {
        match broker::call(client, &path, None, OUTCOME_WAIT_S + 30) {
            Ok((200, r)) => {
                if let Some(o) = parse_outcome(&r) {
                    return Some(o);
                }
                if !r.get("download_outcome").is_some_and(Value::is_null) {
                    return None; // absent or malformed: asking again will not help
                }
            }
            _ => return None,
        }
    }
    None
}

/// Fetch the body of approved request `id` (whose answer carries the ticket) into `target`.
pub fn fetch(client: &Client, id: &str, answer: &Value, mut target: Target) -> R {
    let ticket = answer
        .get("download")
        .and_then(|d| d.get("ticket"))
        .and_then(Value::as_str)
        .ok_or_else(|| {
            die(
                "the broker approved the call but sent no download ticket",
                BROKER,
            )
        })?;
    // a reader that closes early (`-o - | head`) must make a write fail (the abort path below), not kill asb
    broker::ignore_sigpipe();
    target.open()?;
    let mut received: u64 = 0;
    let mut status: Option<u16> = None;
    match client.stream_get(
        &format!("/v1/requests/{id}/body"),
        &[("X-Asb-Ticket", ticket)],
        READ_TIMEOUT,
    ) {
        Err(e) => eprintln!("asb: {e}"),
        Ok((code, _, reader)) if code != 200 => {
            // refused before any body byte: a JSON error
            let mut raw = Vec::new();
            let _ = reader.take(BUF as u64).read_to_end(&mut raw);
            let r: Value = serde_json::from_slice(&raw).unwrap_or(Value::Null);
            pickup_die(&r)?; // an ended or refused session or plan keeps its own exit code
            eprintln!(
                "asb: {}",
                broker::error_text(&r, &format!("broker returned {code}"))
            );
        }
        Ok((_, headers, mut reader)) => {
            match headers
                .get("x-asb-upstream-status")
                .and_then(|s| s.trim().parse::<u16>().ok())
            {
                None => eprintln!("asb: the broker's answer carries no upstream status"),
                Some(s) => {
                    eprintln!("HTTP {s}");
                    // a session download: calls left and what was captured, as an in-memory session call says
                    if let Some(si) = headers
                        .get("x-asb-session")
                        .and_then(|h| serde_json::from_str::<Value>(h).ok())
                        .filter(Value::is_object)
                    {
                        eprintln!("{}", crate::cmd_http::session_note(&si));
                    }
                    status = Some(s);
                    let mut buf = vec![0u8; BUF];
                    loop {
                        match reader.read(&mut buf) {
                            Ok(0) => break, // a clean end OR a cut inside a chunk: the broker decides below
                            Ok(n) => {
                                if let Err(e) = target.write(&buf[..n]) {
                                    let shown = target.shown.clone();
                                    return Err(die(
                                        format!("download aborted: cannot write {shown}: {e}"),
                                        BROKER,
                                    ));
                                }
                                received += n as u64;
                            }
                            Err(e) if e.kind() == ErrorKind::Interrupted => continue,
                            Err(_) => break,
                        }
                    }
                }
            }
        }
    }
    let outcome = ask_outcome(client, id);
    if let Some(s) = status {
        if is_whole(outcome.as_ref(), received) {
            target.commit(received)?;
            return Ok(if s < 400 { 0 } else { HTTP_ERROR });
        }
    }
    let label = match &outcome {
        Some((l, _)) if l != "complete" => Some(l.as_str()),
        _ => None, // missing, or `complete` with another count: interrupted
    };
    let tail = if target.is_stdout() && received > 0 {
        format!("; {received} bytes already on stdout are incomplete")
    } else {
        "; nothing was written".to_string()
    };
    Err(die(
        format!("download aborted: {}{tail}", outcome_text(label)),
        BROKER,
    ))
}

#[cfg(test)]
mod tests {
    use super::*;
    use serde_json::json;

    #[test]
    fn only_complete_with_the_exact_count_is_whole() {
        let o = |l: &str, n: u64| Some((l.to_string(), n));
        assert!(is_whole(o("complete", 10).as_ref(), 10));
        assert!(!is_whole(o("complete", 11).as_ref(), 10));
        assert!(!is_whole(o("complete", 9).as_ref(), 10));
        assert!(!is_whole(o("client_gone", 10).as_ref(), 10));
        assert!(!is_whole(None, 0));
    }

    #[test]
    fn outcome_is_an_object_with_label_and_count() {
        let p = |v: Value| parse_outcome(&json!({"status": "released", "download_outcome": v}));
        assert_eq!(
            p(json!({"outcome": "complete", "bytes": 5})),
            Some(("complete".into(), 5))
        );
        assert_eq!(p(json!(null)), None);
        assert_eq!(p(json!("complete")), None);
        assert_eq!(p(json!({"outcome": "complete", "bytes": -1})), None);
        assert_eq!(p(json!({"outcome": "complete", "bytes": "5"})), None);
        assert_eq!(p(json!({"outcome": "complete"})), None);
        assert_eq!(parse_outcome(&json!({"status": "released"})), None);
    }

    #[test]
    fn every_label_has_fixed_text() {
        assert_eq!(
            outcome_text(Some("credential_in_response")),
            "the response contained the credential"
        );
        assert_eq!(
            outcome_text(Some("too_large")),
            "the response is larger than the broker's download limit"
        );
        assert_eq!(
            outcome_text(Some("upstream_error")),
            "the server's connection failed"
        );
        assert_eq!(
            outcome_text(Some("upstream_timeout")),
            "the server stopped sending"
        );
        assert_eq!(
            outcome_text(Some("revoked")),
            "access was revoked while it ran"
        );
        assert_eq!(
            outcome_text(Some("encoded_response")),
            "the server sent a compressed or encoded response the broker cannot check"
        );
        assert_eq!(
            outcome_text(Some("refused")),
            "the broker refused the download (access ended or the request no longer matches)"
        );
        for other in [Some("client_gone"), Some("\x1b[31mnew"), None] {
            assert_eq!(outcome_text(other), "the transfer was interrupted");
        }
    }

    #[test]
    fn a_pickup_refusal_keeps_the_exit_code_of_any_call() {
        let code = |v: Value| pickup_die(&v).err().map(|d| d.0);
        assert_eq!(
            code(json!({"error": "release failed: plan or client ended"})),
            Some(ENDED)
        );
        assert_eq!(
            code(json!({"error": "release failed: the request no longer matches the plan"})),
            Some(REFUSED)
        );
        assert_eq!(
            code(json!({"error": "session ended", "code": "session_expired"})),
            Some(ENDED)
        );
        assert_eq!(
            code(json!({"error": "x", "code": "session_refused"})),
            Some(REFUSED)
        );
        assert_eq!(code(json!({"error": "release failed: vault"})), None);
        assert_eq!(code(json!({"error": "this client was revoked"})), None);
        assert_eq!(code(Value::Null), None);
    }

    #[test]
    fn a_directory_is_refused_with_a_usage_error_and_leaves_nothing() {
        let dir = std::env::temp_dir().join(format!("asb-dl-dir-{}", suffix()));
        std::fs::create_dir(&dir).unwrap();
        let err = Target::prepare(dir.to_str().unwrap()).err().unwrap();
        assert_eq!(err.0, USAGE);
        assert_eq!(std::fs::read_dir(&dir).unwrap().count(), 0);
        std::fs::remove_dir_all(&dir).unwrap();
    }

    #[test]
    fn a_dropped_target_leaves_no_temporary_file() {
        let dir = std::env::temp_dir().join(format!("asb-dl-test-{}", suffix()));
        std::fs::create_dir(&dir).unwrap();
        let dest = dir.join("out.bin");
        {
            let mut t = Target::prepare(dest.to_str().unwrap()).unwrap();
            // nothing on disk until the body is about to arrive (the approval wait leaves nothing to clean)
            assert_eq!(std::fs::read_dir(&dir).unwrap().count(), 0);
            t.open().unwrap();
            t.write(b"partial").unwrap();
            assert_eq!(std::fs::read_dir(&dir).unwrap().count(), 1);
        }
        assert_eq!(std::fs::read_dir(&dir).unwrap().count(), 0);
        {
            let mut t = Target::prepare(dest.to_str().unwrap()).unwrap();
            t.open().unwrap();
            t.write(b"whole").unwrap();
            t.commit(5).unwrap();
        }
        assert_eq!(std::fs::read(&dest).unwrap(), b"whole");
        assert_eq!(std::fs::read_dir(&dir).unwrap().count(), 1);
        std::fs::remove_dir_all(&dir).unwrap();
    }
}
