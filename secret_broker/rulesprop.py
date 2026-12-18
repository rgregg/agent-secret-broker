"""Agent-proposed policy: auto-approve rules, `exec.readonly` entries and risk guidance, applied only by a human.

An agent may never change policy, because policy decides what it can do without asking. It may PROPOSE a batch
(request mode `rules`, `asb rules propose --file rules.json`); the human reviews every entry on the approval page,
with the full scope of each rule and the notes the broker works out itself, and applies the entries they tick (or
all of them with one tick). Nothing in this module applies anything; Broker._apply_rules_proposal does, through the
same paths as the Policies page:

  * a rule goes into the credential's stored `auto_rules` (vault metadata, uirules.py), validated by the same
    parser (autorules.parse_stored). Stored rules never match the legacy shared key, take effect at once and can be
    revoked one by one on the credential's Policies page;
  * an `exec.readonly` entry goes into the broker's own stored list (ReadonlyStore: `exec_readonly.json` beside the
    audit log), merged with the config list wherever the classifier reads it, and is removable on an SSH key's
    Policies page;
  * guidance goes through Broker._apply_guidance_entry, exactly like a guidance proposal.

Invariants (enforced in broker.py, tested in tests/test_rules_proposals.py), the same as for guidance proposals:
  * HIGH by code with no model call; never auto-approved by any policy, rule, grant or Always; no notification
    button and no token channel can decide it, only the dashboard or the approval-link page, after a human saw it;
  * the proposal's content (rules, entries, notes, text) appears only on the approval card: notifications and the
    agent's results carry counts and labels, the audit log names and counts;
  * an entry the human did not tick is denied; an expiry is the proposal's or a shorter one the human picks.
"""
import html
import json
import os
import re
import tempfile
import threading
import time

from . import autorules
from . import destguard
from . import execmode
from . import localtime
from . import guidance as guidance_mod
from . import proposals as proposals_mod
from . import sessionrules
from . import sshrules
from . import uirules

MODE = "rules"
MAX_ENTRIES = 150               # rules + readonly entries + guidance entries in one proposal
MAX_GUIDANCE = proposals_mod.MAX_ENTRIES
MAX_PENDING = 2                 # open rule proposals at once
BODY_CAP = 512 * 1024           # whole request body, bytes
MAX_NOTE = 500                  # an agent's note on one entry, characters
MAX_READONLY_STORED = 100
DENY_COOLDOWN_S = 600           # after a denied proposal, that client may not propose again for this long
REASON = "rule proposals always need a human review; always high"
WARNING = ("These change what agents may do without asking you. Every ticked rule releases matching requests at "
           "any risk level; every read-only entry is rated low on every host; guidance can lower ratings.")
EXPIRY_CHOICES = sshrules.EXPIRY_CHOICES          # never, 30, 90 (days)
KINDS = ("rule", "readonly", "guidance")
_BAD = re.compile(r"[\x00-\x08\x0b\x0c\x0e-\x1f\x7f]")
_SAFE = frozenset({"GET", "HEAD", "OPTIONS"})
# programs whose read-only output can still carry secrets: a note, never a block
_LEAKY = frozenset({"cat", "head", "tail", "less", "more", "grep", "journalctl", "env", "printenv", "strings",
                    "docker", "kubectl", "qm", "pct"})
# Programs that run another program, a script or code given as words: on the read-only list (or as an exec rule's
# first word) they would let ANY command follow. Refused outright.
RUNNERS = frozenset({
    "sh", "bash", "zsh", "dash", "ksh", "mksh", "fish", "csh", "tcsh", "ash", "busybox",
    "perl", "ruby", "node", "nodejs", "deno", "bun", "php", "lua", "luajit", "tclsh", "wish", "rscript", "julia",
    "pwsh", "powershell", "java", "jshell", "groovy", "scala", "osascript", "awk", "gawk", "mawk", "nawk", "sed",
    "expect", "gdb", "make", "env", "xargs", "sudo", "doas", "su", "runuser", "pkexec", "nice", "renice", "nohup",
    "timeout", "stdbuf", "setsid", "chroot", "nsenter", "unshare", "flock", "watch", "time", "exec", "eval",
    "command", "builtin", "strace", "ltrace", "taskset", "chrt", "ionice", "systemd-run", "at", "batch", "crontab",
    "ssh", "scp", "sftp", "rsync", "mosh", "telnet", "nc", "ncat", "netcat", "socat", "script", "screen", "tmux",
    "parallel", "find", "vi", "vim", "nvim", "nano", "emacs", "ed", "ex", "less", "more", "man", "git",
    "redis-cli", "mysql", "mariadb", "psql", "sqlite3", "mongosh", "mongo", "influx", "cqlsh", "clickhouse-client",
    "docker-compose", "podman-compose", "nerdctl", "crictl", "ctr", "runc", "crun", "lxc-attach", "lxc-execute",
    "systemd-nspawn", "toolbox", "distrobox", "flatpak-spawn", "firejail", "bwrap", "proot", "fakeroot", "unbuffer"})
_INTERPRETER = re.compile(r"(?:python|pypy|perl|ruby|php|lua|node|tclsh|wish)[0-9.]*", re.ASCII)
# Programs that change or destroy things whatever their words: never rated low by a proposal.
MUTATORS = frozenset({
    "rm", "rmdir", "mv", "cp", "dd", "ln", "mkdir", "touch", "truncate", "tee", "shred", "wipefs", "mkfs", "fdisk",
    "sfdisk", "parted", "mkswap", "swapon", "swapoff", "mount", "umount", "chmod", "chown", "chgrp", "chattr",
    "setfacl", "kill", "killall", "pkill", "reboot", "shutdown", "poweroff", "halt", "init", "telinit", "useradd",
    "userdel", "usermod", "groupadd", "groupdel", "passwd", "chpasswd", "iptables", "ip6tables", "nft", "ufw",
    "sysctl", "modprobe", "rmmod", "insmod", "apt", "apt-get", "dpkg", "dnf", "yum", "rpm", "snap", "flatpak",
    "pip", "pip3", "npm", "yarn", "gem", "cargo", "curl", "wget", "install", "patch", "service", "update-rc.d",
    "hostnamectl", "timedatectl", "localectl", "vzdump", "qmrestore", "pct-restore"})
# Tools whose first word picks what they do: an entry must end with one of these read-only verbs (the words after
# the entry are free, so `docker` alone would allow `docker rm`, and `docker compose` would allow `docker compose down`).
MULTI_VERB = frozenset({
    "systemctl", "docker", "podman", "kubectl", "helm", "zfs", "zpool", "qm", "pct", "pvesm", "pvecm", "pvesh",
    "pveam", "pvenode", "ha-manager", "ip", "virsh", "lxc", "incus", "btrfs", "lvm", "nmcli",
    "loginctl", "networkctl", "resolvectl", "machinectl", "ceph", "rbd", "mdadm", "tailscale", "pm2",
    "supervisorctl", "consul", "nomad", "vault",
    "terraform", "ansible", "aws", "gcloud", "az", "gh", "brew"})
# Verbs only: a noun here (`state`, `health`, `check`) would let its own sub-verbs follow (`terraform state rm`,
# `ceph health mute`).
READ_VERBS = frozenset({
    "list", "ls", "status", "show", "get", "info", "version", "ps", "images", "df", "top", "stats",
    "describe", "display", "summary", "list-units", "list-unit-files", "list-timers", "is-active", "is-enabled",
    "is-failed", "uptime"})
# For a program that has subcommands which run commands, the subcommands that do not: the word right after the
# program must be one of these, exactly (an allow list: new or abbreviated subcommands are refused).
_SAFE_SUBS = {
    "docker": ("ps", "images", "logs", "inspect", "stats", "top", "version", "info", "events", "port", "diff",
               "restart", "stop", "pull", "volume", "network", "compose"),
    "podman": ("ps", "images", "logs", "inspect", "stats", "top", "version", "info", "events", "port", "diff",
               "restart", "stop", "pull", "volume", "network", "compose"),
    "kubectl": ("get", "describe", "logs", "top", "version", "cluster-info", "api-resources", "api-versions",
                "explain", "events", "rollout"),
    "pct": ("list", "status", "config", "pending", "listsnapshot", "df", "cpusets", "start", "stop", "shutdown",
            "reboot"),
    "qm": ("list", "status", "config", "pending", "listsnapshot", "showcmd", "start", "stop", "shutdown", "reboot",
           "reset", "suspend", "resume"),
    "lxc": ("list", "info", "start", "stop", "restart"), "incus": ("list", "info", "start", "stop", "restart"),
    "virsh": ("list", "dominfo", "domstate", "start", "shutdown", "reboot", "net-list", "pool-list", "vol-list",
              "nodeinfo", "version"),
    "machinectl": ("list", "status", "show", "start", "poweroff", "reboot", "list-images"),
    "ip": ("addr", "address", "link", "route", "neigh", "neighbor", "neighbour", "rule", "maddr", "maddress",
           "mroute", "tunnel", "tuntap", "monitor"),
}
# Subcommands that run a command inside a container, guest or namespace: anything could follow them.
_RUNNER_SUBS = {"docker": ("exec", "run", "compose", "container", "start", "attach", "cp", "debug", "create", "service",
                           "stack", "build", "buildx", "builder", "plugin"),
                "podman": ("exec", "run", "container", "start", "attach", "cp", "compose", "create", "build",
                           "kube", "play", "pod"),
                "kubectl": ("exec", "run", "debug", "attach", "cp", "apply", "create", "replace", "patch", "plugin"), "pct": ("exec", "enter", "push"),
                "qm": ("guest", "terminal", "monitor"), "lxc": ("exec",), "incus": ("exec",), "virsh": ("console",),
                "machinectl": ("shell", "login"), "ip": ("netns", "vrf")}


def _program_of(word):
    p = execmode._program(word)
    return p.lower() if p else p


def runner_problem(words):
    """Why an argv prefix lets an arbitrary program or script follow, or None. `words` are the prefix words; the words
    after them are free (rules and the read-only list match by prefix), so a program with a subcommand that runs
    commands (`docker exec`, `qm guest exec`, `ip netns exec`) must have a harmless subcommand fixed right after it."""
    prog = _program_of(words[0])
    if prog is None:
        return "the program must be a bare name or an absolute path in a standard bin directory"
    if prog in RUNNERS or _INTERPRETER.fullmatch(prog):
        return (f"{prog} runs other programs, scripts or code, so anything could follow it; "
                "propose the exact read-only command instead")
    subs = _RUNNER_SUBS.get(prog, ())
    if not subs:
        return None
    compose_read = prog in ("docker", "podman") and words[1:2] == ["compose"] and len(words) >= 3 \
        and words[2] in READ_VERBS
    if len(words) < 2 or words[1].startswith("-"):
        return (f"{prog} needs its subcommand right after it (for example `{prog} list`): with nothing fixed there, "
                f"`{prog} {subs[0]}` could follow and run anything")
    for w in words[1:]:
        lw = w.lower()
        # (also an abbreviation: iproute2 reads `ip net exec` as `ip netns exec`)
        hit = lw in subs or (not lw.startswith("-") and any(sub.startswith(lw) for sub in subs))
        if hit and not (compose_read and w == "compose"):
            return f"{prog} {w} runs commands inside a guest, container or namespace, so anything could follow it"
    if words[1] not in _SAFE_SUBS[prog]:
        return (f"{prog} {words[1]} is not a subcommand the broker knows cannot run other commands; it accepts "
                f"{', '.join(_SAFE_SUBS[prog])}")
    return None


def readonly_problem(entry):
    """Why an exec.readonly entry cannot be proposed (it would rate a runner, a mutating program or an open verb
    low on every host), or None."""
    prefix, flags = execmode._extension_split(entry)
    why = runner_problem(prefix)
    if why:
        return why
    prog = _program_of(prefix[0])
    if prog in MUTATORS:
        return f"{prog} changes or deletes things; it can never be rated low by a proposal"
    if prog in MULTI_VERB and (len(prefix) < 2 or prefix[-1] not in READ_VERBS):
        return (f"{prog} does different things by its next word; end the entry with a read-only verb such as "
                f"`{prog} list` or `{prog} status`")
    if prog not in MULTI_VERB and prog not in _KNOWN_READERS:
        return (f"the broker does not know {prog} to be read-only; a proposal can add only programs it knows (the "
                "operator can still add others to exec.readonly in the config)")
    bad = sorted(f for f in flags if _acting_flag(prog, f))
    if bad:
        return f"the flag {bad[0]} makes the program act, not read"
    return None


def _note(v, where):
    """An agent's optional note on an entry: plain text, shown escaped and labelled unverified."""
    if v is None:
        return ""
    if not isinstance(v, str) or len(v) > MAX_NOTE or _BAD.search(v) or guidance_mod.hidden_problem(v):
        raise ValueError(f"{where}.note must be plain text of at most {MAX_NOTE} characters")
    return v.strip()


def _expiry(v, where):
    if v is None:
        return "never"
    v = str(v) if isinstance(v, int) and not isinstance(v, bool) else v
    if v not in EXPIRY_CHOICES:
        raise ValueError(f"{where}.expiry must be one of {', '.join(EXPIRY_CHOICES)} (days)")
    return v


def shorter(a, b):
    """The shorter of two expiry choices ("never" is the longest)."""
    rank = {"never": 10 ** 6}
    return min(a, b, key=lambda x: rank.get(x, int(x) if x.isdigit() else 10 ** 6))


# ---------------------------------------------------------------- validation
def validate(body, secrets_cfg, internal, client_active, now=None):
    """The agent's proposal -> (entries, credential names). `body` holds `rules`, `exec_readonly` and `guidance`
    lists (any may be missing, not all) and an optional `note`. Raises ValueError naming the field; messages carry
    field names and the agent's own values only, never anything stored."""
    now = time.time() if now is None else now
    if not isinstance(body, dict):
        raise ValueError("the proposal must be an object with rules, exec_readonly and/or guidance")
    unknown = sorted(set(body) - {"rules", "exec_readonly", "guidance", "note"})
    if unknown:
        raise ValueError(f"{unknown[0]} is not a proposal field (rules, exec_readonly, guidance, note)")
    rules, ro, gd = (body.get(k) if body.get(k) is not None else [] for k in ("rules", "exec_readonly", "guidance"))
    for k, v in (("rules", rules), ("exec_readonly", ro), ("guidance", gd)):
        if not isinstance(v, list):
            raise ValueError(f"{k} must be a list")
    total = len(rules) + len(ro) + len(gd)
    if not 1 <= total <= MAX_ENTRIES:
        raise ValueError(f"a proposal has 1 to {MAX_ENTRIES} entries in all")
    if len(gd) > MAX_GUIDANCE:
        raise ValueError(f"guidance has at most {MAX_GUIDANCE} entries")
    known = {n for n in secrets_cfg if n not in internal}
    out, seen = [], set()
    for i, r in enumerate(rules):
        out.append(_rule_entry(r, f"rules[{i}]", secrets_cfg, known, client_active, now, seen))
    seen_ro = set()
    for i, r in enumerate(ro):
        where = f"exec_readonly[{i}]"
        if isinstance(r, str):
            r = {"entry": r}
        if not isinstance(r, dict) or not set(r) <= {"entry", "note", "expiry"} or "entry" not in r:
            raise ValueError(f'{where} must be a string or {{"entry": ..., "note"?, "expiry"?}}')
        entry = r["entry"]
        if not execmode._extension_ok(entry):
            raise ValueError(f"{where} must be a program name (or an absolute path in a standard bin directory), "
                             "up to two plain subcommand words, then up to 10 flags such as -a or --all")
        why = readonly_problem(entry)
        if why:
            raise ValueError(f"{where}: {why}")
        if entry in seen_ro:
            raise ValueError(f"{where} is listed twice")
        seen_ro.add(entry)
        out.append({"kind": "readonly", "entry": entry, "note": _note(r.get("note"), where),
                    "expiry": _expiry(r.get("expiry"), where), "label": f"exec.readonly: {entry}"})
    seen_g = set()
    for i, g in enumerate(gd):
        where = f"guidance[{i}]"
        if not isinstance(g, dict) or not {"name", "text"} <= set(g) <= {"name", "text", "note"}:
            raise ValueError(f'{where} must be {{"name": ..., "text": ..., "note"?}}')
        name = g["name"]
        if not isinstance(name, str) or name not in known:
            raise ValueError(f"{where}.name: unknown secret name")
        if name in seen_g:
            raise ValueError(f"{where}: duplicate guidance for {name}")
        seen_g.add(name)
        try:
            text = guidance_mod.validate_text(g["text"])
        except ValueError as e:
            raise ValueError(f"{where}: {e}") from None
        cur = secrets_cfg[name].get("guidance") or ""
        out.append({"kind": "guidance", "name": name, "text": text, "length": len(text),
                    "sha": guidance_mod.digest(text) or "", "base": guidance_mod.digest(cur) or "",
                    "note": _note(g.get("note"), where), "label": f"guidance {name}"})
    names = sorted({e["cred"] for e in out if e["kind"] == "rule"} | {e["name"] for e in out if e["kind"] == "guidance"})
    return out, names


def _rule_entry(r, where, secrets_cfg, known, client_active, now, seen):
    if not isinstance(r, dict):
        raise ValueError(f"{where} must be an object")
    if "secrets" in r:
        raise ValueError(f"{where}: name one credential per rule with secret (split a rule that covers several)")
    cred = r.get("secret")
    if not isinstance(cred, str) or cred not in known:
        raise ValueError(f"{where}.secret: unknown secret name")
    sc = secrets_cfg[cred]
    if r.get("mode") == "ssh_sign":
        raise ValueError(f"{where}.mode ssh_sign: SSH signing rules stay in the configuration or are made from an "
                         "approval card; propose http, env, exec, http_session or ws_session rules")
    stored = sorted(set(r) & autorules.STORED_KEYS)
    if stored:
        raise ValueError(f"{where}.{stored[0]} is set by the broker when the rule is stored; leave it out")
    raw = {k: v for k, v in r.items() if k not in ("secret", "note", "expiry")}
    probe = {**raw, "id": "proposal", "by": "proposal", "at": sshrules.iso(now)}
    try:
        [rule] = autorules.parse_stored([probe], cred, field="rules", ssh=bool(sc.get("ssh")))
    except ValueError as e:
        raise ValueError(str(e).replace("rules[0]", where, 1)) from None
    if session_hosts_problem(rule, sc):
        raise ValueError(f"{where}: a session rule's hosts must be among the credential's allowed hosts")
    if rule["mode"] == "exec" and rule.get("argv"):
        why = runner_problem(list(rule["argv"]))
        if why:
            raise ValueError(f"{where}.argv: {why}")
    for c in rule["clients"]:
        if not client_active(c):
            raise ValueError(f"{where}.clients: {c} is not an active enrolled client")
    key = (cred, rule["name"].lower())
    if key in seen:
        raise ValueError(f"{where}.name {rule['name']!r} is used twice for {cred}")
    seen.add(key)
    return {"kind": "rule", "cred": cred, "raw": raw, "name": rule["name"], "mode": rule["mode"],
            "scope": uirules.describe(rule), "notes": rule_notes(rule, sc), "clients": sorted(rule["clients"]),
            "note": _note(r.get("note"), where), "expiry": _expiry(r.get("expiry"), where),
            "label": f"rule {cred}: {rule['name']}"}


def session_hosts_problem(rule, sc):
    """True when a session rule names a host the credential does not allow (it could never match)."""
    if rule["mode"] not in sessionrules.MODES:
        return False
    allowed = destguard.host_parts(sc.get("allowed_hosts") or [])
    hosts = [h.rsplit(":", 1)[0] for h in rule["hosts"]] if rule["mode"] == "http_session" else [rule["host"]]
    return not all(h in allowed for h in hosts)


def rule_notes(rule, sc):
    """What the broker itself says about a rule's reach: fixed sentences from validated fields."""
    out = []
    m = rule["mode"]
    if m == "http":
        unsafe = sorted(set(rule["methods"]) - _SAFE)
        if unsafe:
            out.append(f"Can change things: {', '.join(unsafe)} requests are released without asking.")
        if rule["path_prefix"] in ("", "/"):
            out.append("Covers every path on the host.")
        if rule["scheme"] == "http":
            out.append("Plain http: the credential crosses the network unencrypted.")
        allowed = destguard.host_parts(sc.get("allowed_hosts") or [])
        if allowed and rule["host"] not in allowed:
            out.append("The host is not among the credential's allowed hosts, so this rule can never match.")
    elif m == "env":
        out.append("Runs exactly this command (these words, no more) with the credential's values in its "
                   "environment; the program decides what it does with them.")
    elif m == "exec" and rule.get("script_sha256"):
        out.append("Runs only a script whose exact text has one of the pinned SHA-256 hashes, over SSH on the listed "
                   "hosts, without asking.")
    elif m == "exec":
        out.append("Runs ANY plain command that starts with these words, over SSH on the listed hosts, without "
                   "asking: the words after them are free.")
        if len(rule["argv"]) == 1:
            out.append(f"Only one word is fixed: every {rule['argv'][0]} command on those hosts is covered.")
        if _program_of(rule["argv"][0]) in MUTATORS or _program_of(rule["argv"][0]) in MULTI_VERB:
            out.append("This program can change things on the host.")
    elif m == "http_session":
        unsafe = sorted(set(rule["methods"]) - _SAFE)
        out.append("Opens a whole session without asking: every call inside it is released."
                   + (f" Including {', '.join(unsafe)}." if unsafe else ""))
    elif m == "ws_session":
        out.append("Opens a whole WebSocket session without asking." +
                   (" Message types are pinned to the rule's list." if rule.get("allow_send") is not None
                    else " Whatever the credential's own lists allow can be sent."))
    out.append("Any enrolled client (never the legacy shared key)." if not rule["clients"]
               else f"Only for client{'s' if len(rule['clients']) > 1 else ''} {', '.join(sorted(rule['clients']))}.")
    return out


# single-purpose programs known to only read (anything else gets a strong warning on the card)
# Flag names that make a program act, for every program. A long flag is refused when it is any abbreviation of one
# (getopt_long and iproute2 accept unique prefixes: `--del` is `--delete`, `-ba` is ip's `-batch`).
_ACTING_LONG = ("exec", "execdir", "ok", "okdir", "delete", "fprint", "fprintf", "fls", "remove", "force", "write",
                "output", "in-place", "eval", "command", "script", "file", "repair", "fix", "apply", "yes", "purge",
                "prune", "reset", "set", "kill", "batch", "compile")
# Short options that make an otherwise read-only program act, refused alone or bundled (`ss -Kt`).
_ACTING_SHORT = {"ss": "K", "sensors": "s", "file": "C", "ping": "f", "ip": "b"}


def _acting_flag(prog, flag):
    """Whether an exec.readonly flag (as listed, `-x`, `-xyz` or `--long`) could make `prog` act."""
    name = flag.split("=")[0]
    if name.startswith("--"):
        word = name[2:]
        return bool(word) and any(a.startswith(word) for a in _ACTING_LONG)
    letters = name[1:]
    if any(c in _ACTING_SHORT.get(prog, "") for c in letters):
        return True
    # a single-dash word (`-exec`, ip's `-force`): a long name, also abbreviated
    return len(letters) > 1 and any(a.startswith(letters) for a in _ACTING_LONG)
# (Not here: programs that change things with plain words, such as `date MMDDhhmm`, `hostname NAME`, `route add`,
# `ifconfig eth0 down` and `pvesubscription set`, or with short flags, such as `ethtool -s`, `arp -d` and
# `nvidia-smi -r`.) A proposal may add only these or a MULTI_VERB read verb.
_KNOWN_READERS = frozenset({
    "pveversion", "findmnt", "lsblk", "df", "du", "uptime", "free", "uname", "lscpu", "lspci", "lsusb",
    "lsmod", "ss", "sensors", "nproc", "id", "whoami", "who", "w", "last", "vmstat", "iostat", "mpstat",
    "pidstat", "dmidecode", "blkid", "stat", "file", "wc", "ls", "ps", "pgrep", "pidof", "lsof",
    "getent", "dig", "host", "nslookup", "ping", "traceroute", "mtr", "netstat", "numfmt", "arch", "zdb", "arcstat", "pvs", "vgs", "lvs", "pvdisplay",
    "vgdisplay", "lvdisplay", "pveperf", "cat", "head", "tail", "grep", "printenv", "strings", "journalctl"})


def readonly_notes(entry, have):
    prefix, flags = execmode._extension_split(entry)
    out = ["Rated low on every host for every SSH key (released without asking when your policy allows low): "
           f"{' '.join(prefix)} with " + (f"only the flags {', '.join(sorted(flags))}" if flags else "no flags")
           + " and plain words."]
    prog = _program_of(prefix[0])
    if prog in _LEAKY:
        out.append("This program can print file contents, configuration or environment: check what it may read.")
    if entry in have:
        out.append("Already on the list: applying it changes nothing.")
    return out


def outcome(req, status):
    """Agent-facing result for a proposal that ended with no apply step: labels only."""
    labels = [e["label"] for e in req.spec["entries"]]
    if status == "failed":
        return {"applied": [], "denied": [], "failed": labels}
    return {"applied": [], "denied": labels, "failed": []}


def counts(entries):
    return {k: sum(e["kind"] == k for e in entries) for k in KINDS}


def summary(entries):
    c = counts(entries)
    parts = [f"{c['rule']} rule{'' if c['rule'] == 1 else 's'}" if c["rule"] else "",
             f"{c['readonly']} read-only command{'' if c['readonly'] == 1 else 's'}" if c["readonly"] else "",
             f"{c['guidance']} guidance entr{'y' if c['guidance'] == 1 else 'ies'}" if c["guidance"] else ""]
    return ", ".join(p for p in parts if p)


# ---------------------------------------------------------------- stored exec.readonly
class ReadonlyStore:
    """The `exec.readonly` entries a human applied from a proposal, kept in `exec_readonly.json` beside the audit
    log (the broker's data directory), so they survive restarts and redeploys and need no config edit. Each entry:
    {"entry", "by", "at", "expires_at"|None, "proposal"}. Without a path (no audit log) they live in memory only."""

    def __init__(self, path):
        self.path = path
        self.lock = threading.Lock()
        self.items = []
        self.load_problem = None        # set by the broker when the file on disk could not be read
        if path and os.path.exists(path):
            with open(path, encoding="utf-8") as f:
                data = json.load(f)
            self.items = self._check(data)

    @staticmethod
    def _check(data):
        if not isinstance(data, list) or len(data) > MAX_READONLY_STORED:
            raise ValueError("exec_readonly.json must be a list of up to 100 entries")
        out = []
        for d in data:
            if (not isinstance(d, dict) or not execmode._extension_ok(d.get("entry"))
                    or not isinstance(d.get("by"), str)):
                raise ValueError("exec_readonly.json has an entry that is not valid")
            sshrules.to_epoch(d.get("at"))
            if d.get("expires_at") is not None:
                sshrules.to_epoch(d["expires_at"])
            out.append({"entry": d["entry"], "by": d["by"][:120], "at": d["at"], "expires_at": d.get("expires_at"),
                        "proposal": d.get("proposal") if isinstance(d.get("proposal"), str) else None})
        return out

    def _save(self, items):
        if self.path:
            d = os.path.dirname(self.path) or "."
            fd, tmp = tempfile.mkstemp(dir=d, prefix=".exec_readonly.")
            try:
                with os.fdopen(fd, "w", encoding="utf-8") as f:
                    json.dump(items, f, indent=1)
                os.replace(tmp, self.path)
            except BaseException:
                try:
                    os.unlink(tmp)
                except OSError:
                    pass
                raise
        self.items = items

    def active(self, now=None):
        now = time.time() if now is None else now
        return [d for d in self.items if not d["expires_at"] or sshrules.to_epoch(d["expires_at"]) > now]

    def entries(self, now=None):
        return sorted({d["entry"] for d in self.active(now)})

    def add(self, new, by, days, proposal, now=None, check=None):
        """Add entries (strings). Returns the ones added (an entry already stored is replaced: the new expiry wins).
        Raises ValueError at the cap, OSError when the file cannot be written, PermissionError if `check` returns
        False under the lock."""
        now = time.time() if now is None else now
        with self.lock:
            if check is not None and not check():
                raise PermissionError("revoked")
            keep = [d for d in self.active(now) if d["entry"] not in new]
            if len(keep) + len(new) > MAX_READONLY_STORED:
                raise ValueError("cap")
            exp = sshrules.iso(now + days * 86400) if days else None
            self._save(keep + [{"entry": e, "by": str(by)[:120] or "unknown", "at": sshrules.iso(now),
                                "expires_at": exp, "proposal": proposal} for e in new])
            return list(new)

    def remove(self, entry):
        with self.lock:
            if not any(d["entry"] == entry for d in self.items):
                return False
            self._save([d for d in self.items if d["entry"] != entry])
            return True


def section_html(store, config_entries, csrf, secret):
    """The Policies page section of an SSH key: the stored read-only entries with Remove, and the config ones."""
    e = html.escape
    banner = ("" if not store.load_problem else
              "<p class=err>The stored list could not be read at startup, so none of its entries apply. "
              + (f"The file was kept as <code>{e(store.load_problem)}</code> beside the audit log. "
                 if store.load_problem != "unreadable" else "")
              + "Check it, then re-add what you still want.</p>")
    rows = "".join(
        f"<tr><td data-label=Entry><span class=mono>{e(d['entry'])}</span></td><td data-label=Added>{localtime.tag(d['at'])}"
        f"<br><small class=muted>{e(d['by'])}</small></td><td data-label=Expires>{localtime.tag(d['expires_at']) or 'never'}</td>"
        "<td><form method=post action='/policies/exec_readonly/remove'>"
        f"<input type=hidden name=csrf value='{e(csrf)}'><input type=hidden name=secret value='{e(secret)}'>"
        f"<input type=hidden name=entry value='{e(d['entry'])}'>"
        "<button class='btn deny' type=submit>Remove</button></form></td></tr>" for d in store.active())
    cfg = ", ".join(f"<span class=mono>{e(x)}</span>" for x in config_entries) or "none"
    return ("<section class=arules><h3>Read-only commands (every SSH key)</h3>"
            "<p class=muted>Commands added here are rated low on every host, for every key, like the built-in "
            "read-only list. They were applied from agent proposals you approved; remove one and the next such "
            "command asks again.</p>" + banner
            + ("<table class=tbl><thead><tr><th>Entry</th><th>Added</th><th>Expires</th><th></th></tr></thead>"
               f"<tbody>{rows}</tbody></table>" if rows else "<p class=muted>None stored.</p>")
            + f"<p><small class=muted>From the configuration (edit <code>exec.readonly</code>): {cfg}</small></p>"
            "</section>")


# ---------------------------------------------------------------- card
CSS = """
.rprop h3{margin:.8rem 0 .3rem;font-size:.95rem}
.rpscope{font:.85rem/1.4 ui-monospace,monospace;overflow-wrap:anywhere;margin:.2rem 0}
.rnotes{margin:.3rem 0 0 1.1rem;padding:0;font-size:.85rem}
.ragent{margin:.4rem 0 0;padding:.3rem .5rem;border-left:3px solid var(--line);font-size:.85rem;color:var(--muted)}
.rall{display:flex;align-items:center;gap:.5rem;min-height:2.5rem;margin:.6rem 0;font-weight:600}
.rall input{width:1.2rem;height:1.2rem}
"""

JS = r"""
function asbRAll(c){var f=c.form||document;f.querySelectorAll('input[data-gapply]').forEach(function(x){
  x.checked=c.checked;});if(typeof asbGSync==='function')asbGSync(document);}
"""

# run once in a real page (CSP allows no inline handlers): the Apply-all tick sets every entry's tick, and unticking
# one entry afterwards clears Apply all (the server applies everything while it is ticked)
JS_INIT = r"""
;document.addEventListener('change',function(e){var t=e.target;if(!t||!t.hasAttribute||!t.hasAttribute('data-gapply'))return;
  if(t.name==='apply_all'){asbRAll(t);return;}
  var a=t.form&&t.form.querySelector('input[name=apply_all]');if(a&&!t.checked&&a.checked){a.checked=false;asbGSync(document);}});
"""


def describe_html(req):
    """(what_html, note_html) for the card header: counts and the warning."""
    e = html.escape
    return (f"<b>Policy proposal</b>: {e(summary(req.spec['entries']))}<br><span class=muted>{e(WARNING)}</span>",
            "Proposed by the requesting agent. Nothing changes unless you tick entries (or Apply all) and press "
            "Apply selected. Deny and expiry change nothing.")


def _agent_note(text):
    if not text:
        return ""
    # one line: a line break or control character in it is shown as <U+XXXX>, never dropped or obeyed
    shown = "".join(ch if ord(ch) >= 32 and ord(ch) != 127 else f"<U+{ord(ch):04X}>" for ch in text)
    return f"<p class=ragent>Agent's note (unverified): {proposals_mod._esc(shown)}</p>"


def _pick(i):
    return (f"<label class=gpick><input type=checkbox name='apply_{i}' value=1 data-gapply> Apply this one</label>")


def _rule_html(i, ent):
    e = html.escape
    notes = "".join(f"<li>{e(n)}</li>" for n in ent["notes"])
    exp = "never expires" if ent["expiry"] == "never" else f"expires after {ent['expiry']} days"
    raw = json.dumps({"secret": ent["cred"], **ent["raw"]}, sort_keys=True)
    return (f"<details class=gentry><summary><b>{e(ent['cred'])}</b> <span class='pill plain'>{e(ent['mode'])}</span> "
            f"{proposals_mod._esc(ent['name'])}</summary><div class=gbody>"
            f"<p class=rpscope>{proposals_mod._esc(ent['scope'])}</p><ul class=rnotes>{notes}</ul>"
            f"<p><small class=muted>Proposed: {e(exp)}. Stored as:</small></p>"
            f"<p class=rpscope><small>{proposals_mod._esc(raw)}</small></p>"
            f"{_agent_note(ent['note'])}{_pick(i)}</div></details>")


def _readonly_html(i, ent, have):
    e = html.escape
    notes = "".join(f"<li>{e(n)}</li>" for n in readonly_notes(ent["entry"], have))
    exp = "never expires" if ent["expiry"] == "never" else f"expires after {ent['expiry']} days"
    return (f"<details class=gentry><summary><span class=mono>{e(ent['entry'])}</span></summary><div class=gbody>"
            f"<ul class=rnotes>{notes}</ul><p><small class=muted>Proposed: {e(exp)}.</small></p>"
            f"{_agent_note(ent['note'])}{_pick(i)}</div></details>")


def actions_html(broker, req):
    """Every entry with its scope, notes and a tick; an Apply-all tick, the expiry choice and the two buttons."""
    ents = req.spec["entries"]
    have = set(broker.exec_readonly_entries())
    parts = {"rule": [], "readonly": [], "guidance": []}
    for i, ent in enumerate(ents):
        if ent["kind"] == "rule":
            parts["rule"].append(_rule_html(i, ent))
        elif ent["kind"] == "readonly":
            parts["readonly"].append(_readonly_html(i, ent, have))
        else:
            g = {"name": ent["name"], "text": ent["text"], "base": ent["base"]}
            parts["guidance"].append(proposals_mod.entry_html(broker, i, g, len(ents)).replace(
                "</label></div></details>", "</label>" + _agent_note(ent["note"]) + "</div></details>", 1))
    body = ""
    for kind, title in (("rule", "Auto-approve rules (stored on each credential, live at once)"),
                        ("readonly", "Read-only remote commands (exec.readonly, every SSH key)"),
                        ("guidance", "Risk guidance")):
        if parts[kind]:
            body += f"<h3>{title}: {len(parts[kind])}</h3>" + "".join(parts[kind])
    n = len(ents)
    note = req.spec.get("note") or ""
    opts = "".join(f"<option value='{c}'>at most {c} days</option>" for c in EXPIRY_CHOICES if c != "never")
    return (f"<div class='gprop rprop'>{_agent_note(note)}{body}</div>"
            f"<label class=rall><input type=checkbox name=apply_all value=1 data-gapply> "
            f"Apply all {n} entr{'y' if n == 1 else 'ies'} (I have reviewed them)</label>"
            "<label>Expiry of applied rules and commands: <select name=rules_expiry>"
            "<option value='' selected>as proposed</option>" + opts + "</select></label>"
            "<div class=decide-row><button class='btn approve' name=decision value=approve "
            "data-gapply-btn>Apply selected</button>"
            "<button class='btn deny' name=decision value=deny>Deny all</button></div>"
            "<p class=scope><small class=muted>Only ticked entries are applied; the rest are denied. An expiry you "
            "pick here only shortens what was proposed. Applied rules can be revoked on each credential's "
            "Policies page. No standing approval can cover a proposal.</small></p>")
