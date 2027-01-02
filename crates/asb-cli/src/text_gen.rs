// The CLI's help and guide text. The words live in crates/asb-cli/text/ and are edited there; a new `asb help` topic
// needs a file in text/help/, an entry in HELP_TOPICS and an arm in `help` (the test below checks all three agree).

/// What `asb` and `asb --help` print.
pub const DOC: &str = include_str!("../text/doc.txt");

/// What `asb guide` prints.
pub const GUIDE: &str = include_str!("../text/guide.txt");

/// The instruction block `asb agent-setup` writes between its markers (without the marker lines).
pub const AGENT_BLOCK_BODY: &str = include_str!("../text/agent_block_body.txt");
pub const AGENT_MARK: &str = "asb:agent-setup";
pub const AGENT_BLOCK_VERSION: u32 = 5;

/// Where an update comes from, and the steps an agent follows: compiled in, never read from the broker.
pub const RELEASE_URL: &str = "https://github.com/rgregg/agent-secret-broker/releases/latest";
pub const UPDATE_STEPS: &str = include_str!("../text/update_steps.txt");

/// The commands that have `asb help COMMAND` text, in the order `asb help` lists them.
pub const HELP_TOPICS: &[&str] = &["ws", "plan", "list", "which", "status", "version", "audit", "http", "session", "sudo", "exec", "run", "store", "request-credential", "update", "ssh-agent", "fingerprint", "guidance", "rules", "hosts", "admin", "enroll", "agent-setup", "guide"];

/// The text of `asb help COMMAND`.
pub fn help(topic: &str) -> Option<&'static str> {
    match topic {
        "ws" => Some(include_str!("../text/help/ws.txt")),
        "plan" => Some(include_str!("../text/help/plan.txt")),
        "list" => Some(include_str!("../text/help/list.txt")),
        "which" => Some(include_str!("../text/help/which.txt")),
        "status" => Some(include_str!("../text/help/status.txt")),
        "version" => Some(include_str!("../text/help/version.txt")),
        "audit" => Some(include_str!("../text/help/audit.txt")),
        "http" => Some(include_str!("../text/help/http.txt")),
        "session" => Some(include_str!("../text/help/session.txt")),
        "sudo" => Some(include_str!("../text/help/sudo.txt")),
        "exec" => Some(include_str!("../text/help/exec.txt")),
        "run" => Some(include_str!("../text/help/run.txt")),
        "store" => Some(include_str!("../text/help/store.txt")),
        "request-credential" => Some(include_str!("../text/help/request-credential.txt")),
        "update" => Some(include_str!("../text/help/update.txt")),
        "ssh-agent" => Some(include_str!("../text/help/ssh-agent.txt")),
        "fingerprint" => Some(include_str!("../text/help/fingerprint.txt")),
        "guidance" => Some(include_str!("../text/help/guidance.txt")),
        "rules" => Some(include_str!("../text/help/rules.txt")),
        "hosts" => Some(include_str!("../text/help/hosts.txt")),
        "admin" => Some(include_str!("../text/help/admin.txt")),
        "enroll" => Some(include_str!("../text/help/enroll.txt")),
        "agent-setup" => Some(include_str!("../text/help/agent-setup.txt")),
        "guide" => Some(include_str!("../text/help/guide.txt")),
        _ => None,
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn every_help_topic_has_a_file_and_an_arm() {
        let dir = concat!(env!("CARGO_MANIFEST_DIR"), "/text/help");
        let mut files: Vec<String> = std::fs::read_dir(dir)
            .unwrap()
            .map(|e| e.unwrap().file_name().into_string().unwrap())
            .map(|n| n.strip_suffix(".txt").expect("only .txt files").to_string())
            .collect();
        files.sort();
        let mut topics: Vec<String> = HELP_TOPICS.iter().map(|t| t.to_string()).collect();
        topics.sort();
        assert_eq!(files, topics);
        for t in HELP_TOPICS {
            let text = help(t).unwrap_or_else(|| panic!("no arm for {t}"));
            let on_disk = std::fs::read_to_string(format!("{dir}/{t}.txt")).unwrap();
            assert_eq!(text, on_disk, "{t}");
        }
        assert_eq!(help("nonsense"), None);
    }
}
