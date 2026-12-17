//! `asb-root-exec --version` is answered as any user, before the root check: `asb sudo` asks it (without sudo) to
//! learn whether the helper takes `--ticket`.

use std::process::Command;

#[test]
fn version_answers_without_root_and_says_it_takes_tickets() {
    let out = Command::new(env!("CARGO_BIN_EXE_asb-root-exec"))
        .arg("--version")
        .output()
        .unwrap();
    assert!(out.status.success(), "{out:?}");
    let text = String::from_utf8(out.stdout).unwrap();
    assert!(text.starts_with("asb-root-exec "), "{text}");
    assert!(text.contains("(tickets)"), "{text}");
}

#[test]
fn anything_else_still_needs_root() {
    if unsafe { libc::geteuid() } == 0 {
        return; // a root test runner would get further; the point is only that --version is the exception
    }
    for a in [vec!["--version", "x"], vec!["--", "/usr/bin/id"]] {
        let out = Command::new(env!("CARGO_BIN_EXE_asb-root-exec"))
            .args(&a)
            .output()
            .unwrap();
        assert_eq!(out.status.code(), Some(2), "{a:?}");
        assert!(String::from_utf8_lossy(&out.stderr).contains("must run as root"));
    }
}
