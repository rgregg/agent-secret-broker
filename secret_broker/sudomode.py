"""Root commands approved by a human: request mode `sudo`.

A helper running as root on the agent's machine (`asb-root-exec`, see
docs/proposals/root-exec.md) asks the broker before it runs a command as root. The request
carries the command (argv), its working directory, the target user and the local user who
asked; it names no credential and the approved answer carries no value, only
{"approved": true}. The helper runs nothing unless it gets that answer.

Invariants (enforced in broker.py, tested in tests/test_sudo_mode.py):
  * off by default: `sudo.enabled` must be true AND the requesting client's id must be in
    `sudo.clients`;
  * HIGH by code with no model call, never auto-approved by policy (`approval: allow`, Always,
    credential grants, SSH rules, a client's auto_modes and YOLO mode: none of them can reach
    this mode). The one exception is a root grant the human made on purpose ("allow every root
    command from this machine for N min", `sudo.timed_grants`): its own kind, pinned to the
    requesting enrolled client, covering only root commands from it until it expires, and
    nothing else covers a root command (grants.ROOT_KIND, approvalopts.covers_root). Each root
    command a grant approves is audited with its exact command line;
  * no notification button can decide it: only the approval page or an approver app showing
    the exact command can;
  * the command is untrusted text. Hidden characters are rejected, every non-ASCII character
    is shown as <U+XXXX> on the card, and arguments are shown shell-quoted so the word
    boundaries are unambiguous;
  * the audit log records the argv (first words, each clipped) and never an environment.

This module holds the config parser, the checks that need no broker state, and the card
text. Everything is plain data in and out so it ports unchanged.
"""
import html
import re
import shlex

from . import clients as clients_mod
from . import guidance as guidance_mod
from . import scripts as scripts_mod

MODE = "sudo"
DEFAULTS = {"enabled": False, "clients": [], "ttl_s": 300, "max_pending_per_client": 3, "timed_grants": True}
TTL_MIN, TTL_MAX = 60, 900
MAX_ARGS = 64
MAX_ARG_CHARS = 4096
MAX_TOTAL_CHARS = 16384
AUDIT_ARGS, AUDIT_ARG_CHARS = 50, 300
TARGET_USERS = ("root",)                    # v1: root only
_BAD_CHARS = re.compile(r"[\x00-\x08\x0b-\x1f\x7f]")      # tab and newline are legal inside an argument
_INVOKER_RE = re.compile(r"^[a-z_][a-z0-9_-]{0,31}$")
AUDIT_COMMAND_CHARS = 4096                  # grant_used.command: the command line, clipped (with its full sha256)
TICKET_TTL_S = 600                          # `asb sudo` gets one just before it runs the helper
MAX_TICKETS = 256
TICKET_RE = re.compile(r"^[A-Za-z0-9_-]{20,64}$")
REASON = "root commands always need a human to read the exact command; always high"
WARNING = ("A helper on the requesting machine asked to run this command as root. The command text is "
           "what the client sent: the broker cannot see what it will really do. Approve only a command "
           "you recognise and meant to allow.")


def _int(v):
    return isinstance(v, int) and not isinstance(v, bool)


def parse_config(raw, field="sudo"):
    """Validate `sudo` -> {"enabled", "clients", "ttl_s", "max_pending_per_client", "timed_grants"}. None means
    the defaults (off; `timed_grants`, whether the card offers a root grant, defaults to true). Raises ValueError
    naming the field."""
    if raw is None:
        raw = {}
    if not isinstance(raw, dict):
        raise ValueError(f"{field} must be an object")
    for k in raw:
        if k not in DEFAULTS:
            raise ValueError(f"{field}.{k} is not a known option")
    out = {**DEFAULTS, **raw}
    for k in ("enabled", "timed_grants"):
        if not isinstance(out[k], bool):
            raise ValueError(f"{field}.{k} must be true or false")
    if not isinstance(out["clients"], list) or not all(
            isinstance(c, str) and clients_mod.ID_RE.fullmatch(c) for c in out["clients"]):
        raise ValueError(f"{field}.clients must be a list of client ids such as c-1a2b3c4d")
    out["clients"] = sorted(set(out["clients"]))
    if not _int(out["ttl_s"]) or not TTL_MIN <= out["ttl_s"] <= TTL_MAX:
        raise ValueError(f"{field}.ttl_s must be a whole number of seconds from {TTL_MIN} to {TTL_MAX}")
    if not _int(out["max_pending_per_client"]) or not 1 <= out["max_pending_per_client"] <= 20:
        raise ValueError(f"{field}.max_pending_per_client must be a whole number from 1 to 20")
    return out


def check_allowed(cfg, client):
    """PermissionError unless sudo requests are enabled and `client` (a client view) may make them.
    The messages say what to fix without revealing the allow-list."""
    if not cfg["enabled"]:
        raise PermissionError("sudo requests are disabled")
    cid = (client or {}).get("id")
    if cid not in cfg["clients"]:
        # names only the requesting client itself (never the list), so its admin knows which id to add
        who = f" ({client.get('name')}, {cid})" if client else ""
        raise PermissionError(f"this client{who} may not make sudo requests: an admin can add its id to "
                              "sudo.clients in the broker config")


def validate(spec):
    """Check the agent-side fields of a sudo request and rewrite `spec` in place to the
    normalized {"argv", "cwd", "user", "invoker"}. Raises ValueError; messages never repeat the
    command."""
    argv = spec.get("argv")
    if (not isinstance(argv, list) or not 1 <= len(argv) <= MAX_ARGS
            or not all(isinstance(a, str) for a in argv)):
        raise ValueError(f"argv must be a list of 1 to {MAX_ARGS} strings")
    if not argv[0]:
        raise ValueError("argv[0] must not be empty")
    if any(len(a) > MAX_ARG_CHARS for a in argv) or sum(len(a) for a in argv) > MAX_TOTAL_CHARS:
        raise ValueError(f"an argument is longer than {MAX_ARG_CHARS} characters, or the command "
                         f"is longer than {MAX_TOTAL_CHARS} in total")
    for a in argv:
        if _BAD_CHARS.search(a):
            raise ValueError("argv contains a control character")
        bad = guidance_mod.hidden_problem(a)
        if bad:
            raise ValueError(f"argv contains hidden characters ({bad[0]} in an argument)")
    user = spec.get("user", "root")
    if user not in TARGET_USERS:
        raise ValueError("user must be root")
    invoker = spec.get("invoker")
    if invoker is not None and not (isinstance(invoker, str) and _INVOKER_RE.fullmatch(invoker)):
        raise ValueError("invoker must be a local user name")
    cwd = scripts_mod.validate_cwd(spec.get("cwd"))
    spec.clear()
    spec.update(argv=list(argv), cwd=cwd, user=user, invoker=invoker)


def command_text(spec):
    """The command as one shell-quoted line: word boundaries are unambiguous, so `a b` (one
    argument) cannot pass for `a` `b` (two). Plain text, not escaped for any output."""
    return shlex.join(spec["argv"])


def visible(text):
    """`text` with tab and newline shown as <U+0009> and <U+000A>. A newline inside a quoted argument is a
    command separator to a shell (`sh -c 'a<newline>b'` runs two commands) but renders as a space almost
    everywhere, so every place that shows a command must make it visible."""
    return text.replace("\n", "<U+000A>").replace("\t", "<U+0009>")


def display_text(argv):
    """The command as one plain-text line for any display: shell-quoted, whitespace controls visible."""
    return visible(shlex.join(argv))


def machine_label(req):
    """The requesting machine as the root-grant texts name it: the machine list's name for its address and the
    address ("nas (10.0.0.5)"), else the address, then the enrolled client it asks through ("client root-helper").
    Several helpers may share a client name; the machine is what the approver must recognise. Plain text."""
    client = (getattr(req, "client", None) or {}).get("name") or "unknown"
    pname, peer = getattr(req, "peer_name", None), getattr(req, "peer", None)
    where = f"{pname} ({peer})" if pname and peer else (pname or peer)
    return f"{where}; client {client}" if where else f"client {client}"


def grant_label(machine):
    """What a root grant covers, in the card's, the apps' and the audit's words."""
    return (f"every root command from {machine} (whatever the command), until it expires "
            "(each one is still recorded in the audit log)")


def grant_confirm(machine):
    """The second question before a root grant is made."""
    return (f"Approve every root command from {machine} for the chosen time? Any command its root helper asks to "
            "run as root is approved without asking until then, whatever it is. Each one is still recorded in "
            "the audit log, and what it changes stays after the grant ends.")


def push_text(spec, machine=None):
    """One line for a notification: the command, clipped; `machine` is the requesting machine's name in the machine
    list (it runs there)."""
    return f"run as root{' on ' + machine if machine else ''}: " + display_text(spec["argv"])[:200]


def audit_command(argv):
    """The exact command line for an audit record, clipped to AUDIT_COMMAND_CHARS: {"command", "command_chars",
    "command_sha256"} (the sha256 and length are of the whole line, so a clipped one can still be matched). The
    request's history detail keeps the full command."""
    import hashlib
    text = display_text(argv)
    out = {"command": text[:AUDIT_COMMAND_CHARS], "command_chars": len(text),
           "command_sha256": hashlib.sha256(text.encode()).hexdigest()}
    if len(text) > AUDIT_COMMAND_CHARS:
        out["command_clipped"] = True
    return out


def details_record(spec):
    """What the request-details store keeps for a root command (the history pop-over): the whole command line,
    unclipped, its directory and who asked. The audit log keeps a clipped line and its sha256 (audit_command)."""
    return {"command": display_text(spec["argv"]), "cwd": spec.get("cwd"), "invoker": spec.get("invoker")}


def retained_html(rec):
    """HTML for `details_record`: the full command, every non-ASCII character shown as <U+XXXX>."""
    if not isinstance(rec, dict) or not isinstance(rec.get("command"), str):
        raise ValueError("bad record")
    return (f"<h3>Full command</h3><pre class=crpurpose><code>{_esc(rec['command'])}</code></pre>"
            f"<p class=muted><small>{len(rec['command'])} characters</small></p>")


def audit_fields(spec):
    """Fields for the audit log: the command's first words, each clipped, the directory and who
    asked. Never an environment."""
    return {"argv": [a[:AUDIT_ARG_CHARS] for a in spec["argv"][:AUDIT_ARGS]],
            "argc": len(spec["argv"]), "cwd": spec.get("cwd"), "target_user": spec["user"],
            "invoker": spec.get("invoker")}


def _esc(text):
    """HTML for untrusted text where every non-ASCII character is shown as <U+XXXX> (the real
    character in the tooltip), so a look-alike cannot pass for an ASCII letter."""
    return "".join(
        html.escape(ch) if ord(ch) < 128 and ch not in "\n\t" else
        f"<span class=gu title=\"{html.escape(ch)}\">&lt;U+{ord(ch):04X}&gt;</span>" for ch in text)


def describe_html(req):
    """(what_html, note_html) for the card header: the exact command, directory and asker."""
    sp = req.spec
    text = command_text(sp)
    na = guidance_mod.non_ascii_count(text)
    flag = (f" <span class='pill warn'>Non-ASCII characters: {na} (shown as U+XXXX)</span>" if na else "")
    if "\n" in text or "\t" in text:
        flag += " <span class='pill warn'>Contains a newline or tab (shown as U+000A / U+0009)</span>"
    where = f"<br>In directory: <code>{_esc(sp['cwd'])}</code>" if sp.get("cwd") else ""
    who = f"<br>Asked by local user: <code>{html.escape(sp['invoker'])}</code> (unverified)" if sp.get("invoker") else ""
    pname, peer = getattr(req, "peer_name", None), getattr(req, "peer", None)
    on = (f"{html.escape(pname)} ({html.escape(peer)}), which says it is {html.escape(req.source)}" if pname and peer
          else html.escape(req.source))
    what = (f"<b>Run as {html.escape(sp['user'])}</b> on {on}:"
            f"<div class=crpurpose><code>{_esc(text)}</code></div>{flag}{where}{who}")
    return what, WARNING
