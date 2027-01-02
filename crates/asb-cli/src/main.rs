//! `asb`: the agent secret broker's command line.
//!
//! Besides its unit tests, the Python test-suite (tests/) runs this binary as a subprocess against a real broker
//! (tests/asb_cli.py).

mod agent_notice;
mod analyse;
mod approval;
mod broker;
mod cmd;
mod cmd_admin;
mod cmd_agent_setup;
mod cmd_audit;
mod cmd_enroll;
mod cmd_env;
mod cmd_exec;
mod cmd_fingerprint;
mod cmd_guidance;
mod cmd_hosts;
mod cmd_http;
mod cmd_plan;
mod cmd_rules;
mod cmd_session;
mod cmd_ssh_agent;
mod cmd_store;
mod cmd_sudo;
mod cmd_ws;
mod difflib;
mod download;
mod exit;
mod pyfmt;
mod ssh_claim;
// hand-kept tables (one help topic per arm), so not rustfmt'd
#[rustfmt::skip]
mod text_gen;
mod update_notice;
mod util;

fn main() {
    // Like most command-line tools, stop quietly when whatever reads our output goes away (`asb list | head`).
    unsafe {
        libc::signal(libc::SIGPIPE, libc::SIG_DFL);
    }
    let args: Vec<String> = std::env::args_os()
        .skip(1)
        .map(|a| a.to_string_lossy().into_owned())
        .collect();
    std::process::exit(cmd::run(&args));
}
