"""What the approver apps show before they may approve a request the notifications cannot decide.

Some kinds (a root command, a remote command, a held WebSocket message, guidance and policy proposals, a plan, a
WebSocket setup change) are decided after a human read something long: the exact command, the script, the message,
every proposed entry. The approval page shows it; the approver app gets the same content here, as plain text, and may
approve only by echoing its `digest`. So:

- the app approves only what it was shown: the digest covers the request id, the text, the approve label and the
  confirmation line, and `approver_api.decide` recomputes it before anything is claimed;
- an app that does not render the review (an older build) never sends a digest, and so can only deny these kinds;
- nothing here is ever clipped. When the text would not fit `MAX_TEXT`, there is no review, only a `hold` sentence
  that sends the human to the approval page.

Every character outside printable ASCII is shown as <U+XXXX> (newlines stay line breaks), as on the page, so a
look-alike or an invisible character cannot pass for something else. No secret value is ever in a review: the texts
are the agent's own (commands, scripts, messages, proposals) and the broker's descriptions of them.

`review(broker, req)` -> `Review` (or None for kinds the app decides without one), and `decide_kwargs` -> the extra
`Broker.decide_via` arguments an app approval of that kind carries (the page's choices, at their most literal: once,
every entry, the requested duration). `entry_url` is the page where a value is typed, for the one kind the app can
never approve (a credential request that needs its value).
"""
import dataclasses
import hashlib
import html.parser
import json

from . import execmode as exec_mod
from . import guidance as guidance_mod
from . import plans as plans_mod
from . import proposals as proposals_mod
from . import rulesprop as rulesprop_mod
from . import sudomode as sudo_mod

MAX_TEXT = 64 * 1024            # characters; a longer review is not sent (the page shows it)
KINDS = ("sudo", "exec", "ws_message", "guidance", "rules", "plan", "credential")
TOO_LONG = "This request is too long to show in the app. Open it on the approval page to read it and decide."


@dataclasses.dataclass(frozen=True)
class Review:
    """`text` is None when the request cannot be approved in the app now; `hold` then says why."""
    text: object = None
    approve_label: str = "Approve"
    confirm: object = None          # a second question the app asks before it approves, or None
    hold: object = None
    digest: object = None

    def view(self):
        if self.text is None:
            return None
        return {"text": self.text, "approve_label": self.approve_label, "confirm": self.confirm,
                "digest": self.digest}


def shown(text):
    """`text` with every character outside printable ASCII (tab, control, non-ASCII, invisible) as <U+XXXX>;
    a newline stays a line break."""
    return "".join(ch if ch == "\n" or 32 <= ord(ch) < 127 else f"<U+{ord(ch):04X}>" for ch in str(text))


def one_line(text):
    """`shown`, with newlines visible too: for anything that must read as one line (a command, where a newline
    inside a quoted argument separates commands to a shell)."""
    return "".join(ch if 32 <= ord(ch) < 127 else f"<U+{ord(ch):04X}>" for ch in str(text))


def block(text):
    """A multi-line text the agent wrote (a script, a held message, guidance), every line behind a `| ` gutter, so no
    line of it can pass for one of the broker's own lines around it (a fake header, a fake end of the script)."""
    return "\n".join("| " + ln for ln in shown(text).split("\n"))


def _digest(rid, text, label, confirm):
    raw = json.dumps([rid, text, label, confirm], ensure_ascii=True, separators=(",", ":"))
    return hashlib.sha256(raw.encode()).hexdigest()


def _ready(req, text, label="Approve", confirm=None):
    text = shown(text.strip("\n"))
    label, confirm = shown(label), (None if confirm is None else shown(confirm))
    if len(text) > MAX_TEXT:
        return Review(hold=TOO_LONG)
    return Review(text=text, approve_label=label, confirm=confirm, digest=_digest(req.id, text, label, confirm))


def _held(why):
    return Review(hold=why)


class _Text(html.parser.HTMLParser):
    """A page fragment as plain text, built as a list of lines (structure kept out of band: no marker character is
    ever put in the text, so no text can pass for one). Tags are dropped, entities decoded, block elements end a
    line, form controls are dropped with their labels' boxes.

    - Flow text (outside <pre>) is shown exactly, each character: spaces are kept as they are (not collapsed), and
      every character that is not printable ASCII, a newline or tab included, is shown as <U+XXXX> (`one_line`).
      So a value cannot start a line of its own, and "a  b" never reads as "a b".
    - <pre> text keeps its lines, each behind the `| ` gutter (see `block`), so agent text there cannot pass for
      the broker's own lines."""
    BLOCK = {"p", "div", "br", "li", "ol", "ul", "pre", "h1", "h2", "h3", "h4", "details", "summary", "tr", "section"}
    SKIP = {"button", "select", "option", "script", "style", "textarea"}

    def __init__(self):
        super().__init__(convert_charrefs=True)
        self.lines = []         # (in a <pre>, text) per finished line
        self.flow = []          # the open flow line's parts
        self.pre_lines = None   # the open <pre>'s lines
        self.pre, self.skip = 0, 0

    def _end_flow(self):
        ln = "".join(self.flow).strip(" ")
        self.flow = []
        if ln:
            self.lines.append((False, ln))

    def _end_pre(self):
        lines = self.pre_lines or []
        if lines and lines[0] == "":
            lines = lines[1:]           # a line break right after <pre> is not content (as in HTML)
        if lines and lines[-1] == "":
            lines = lines[:-1]
        self.lines.extend((True, ln) for ln in lines)
        self.pre_lines = None

    def handle_starttag(self, tag, attrs):
        if tag in self.SKIP:
            self.skip += 1
            return
        if self.skip or self.pre:
            return              # inside <pre> only its text counts (its own lines)
        if tag in self.BLOCK:
            self._end_flow()
        if tag == "li":
            self.flow.append("- ")
        if tag == "pre":
            self.pre, self.pre_lines = 1, [""]

    def handle_endtag(self, tag):
        if tag in self.SKIP:
            self.skip = max(0, self.skip - 1)
            return
        if self.skip:
            return
        if self.pre:
            if tag == "pre":
                self.pre = 0
                self._end_pre()
            return
        if tag in self.BLOCK:
            self._end_flow()

    def handle_data(self, data):
        if self.skip:
            return
        if self.pre:
            first, *rest = data.split("\n")
            self.pre_lines[-1] += first
            self.pre_lines.extend(rest)
        else:
            self.flow.append(one_line(data))

    def text(self):
        if self.pre:
            self._end_pre()
        self._end_flow()
        return "\n".join(("| " + one_line(t)) if in_pre else t for in_pre, t in self.lines)


def page_text(fragment):
    """The plain text of an HTML fragment the approval page shows (see _Text)."""
    p = _Text()
    p.feed(fragment)
    p.close()
    return p.text()


# -- kinds -------------------------------------------------------------------------------------------------------
def _sudo(broker, req):
    sp = req.spec
    lines = [f"Run as {sp['user']} on {one_line(req.source)}:", "", one_line(sudo_mod.command_text(sp)), ""]
    if sp.get("cwd"):
        lines.append(f"In directory: {one_line(sp['cwd'])}")
    if sp.get("invoker"):
        lines.append(f"Asked by local user: {one_line(sp['invoker'])} (unverified)")
    lines += ["", sudo_mod.WARNING]
    return _ready(req, "\n".join(lines), "Run as root",
                  confirm=f"Run this command as {sp['user']} on {one_line(req.source)}?")


def _exec(broker, req):
    sp = req.spec
    st = sp.get("host_state")
    if sp.get("probe") == "checking":
        return _held("The host key is still being checked. Approve appears here once it has been read.")
    if st == "probe_failed":
        return _held(exec_mod.probe_text(sp.get("probe_label")) + " The host key could not be read, so this "
                     "request cannot be approved. Deny it.")
    if sp.get("probe") != "ready":
        return _held("The host key has not been checked, so this request cannot be approved. Deny it.")
    if st is not None and st not in exec_mod.HOST_STATES:
        return _held("The host key state is not known, so this request cannot be approved here. Open it on the "
                     "approval page.")
    lines = []
    confirm = None
    if sp.get("machine_mismatch"):      # first, before anything that names the host (#135 review S1)
        from . import machines as machines_mod
        lines += [machines_mod.mismatch_text(sp["machine_mismatch"]) + ".", ""]
    if st in exec_mod.HOST_STATES:
        fp = sp.get("presented_fp") if exec_mod.host_fields_ok(sp) else None
        if fp is None:
            return _held("The host key could not be read, so this request cannot be approved. Deny it.")
        kind = f" ({sp['presented_type']})" if sp.get("presented_type") else ""
        where = f"{sp['host']}, port {int(sp['port'])}"
        if st == "changed":
            lines += [f"HOST KEY CHANGED for {where}", f"Presented now: {fp}{kind}", f"Pinned: {sp.get('pinned_fp')}",
                      exec_mod.CHANGED_TEXT]
            confirm = (f"The host key of {where} CHANGED. Approve this command once anyway? Nothing is pinned; "
                       "to replace the pinned key, choose that in the app's full view or on the approval page.")
        elif st == "same_key_elsewhere":
            lines += [f"A host and port this key has not pinned: {where}. Same key as {sp.get('same_as') or '?'}.",
                      f"Key presented: {fp}{kind}", exec_mod.FIRST_USE]
        else:
            lines += [f"A host this key has not pinned: {where}.", f"Key presented: {fp}{kind}", exec_mod.FIRST_USE]
        lines.append("Approve once runs this command once and pins nothing.")
        lines.append("")
    lines.append(f"Run on {sp['host']} as {sp['user']} (port {sp['port']}, timeout {sp['timeout_s']}s) "
                 f"for {one_line(req.source)}:")
    lines.append("")
    if "script" in sp:
        sc = sp["script"]
        lines += [f"{sc['interpreter']} script, SHA-256 {exec_mod.script_sha256(sp)}, every line after `| `:", "",
                  block(sc["text"])]
    else:
        lines.append(one_line(exec_mod.remote_payload(sp)[0]))
    lines += ["", exec_mod.WARNING]
    return _ready(req, "\n".join(lines), "Approve once" if st else "Approve", confirm=confirm)


def _ws_message(broker, req):
    sp = req.spec
    msg = getattr(req, "ws_shown", None)
    if msg is None:
        return _held("This message is no longer held: it was sent, denied or dropped.")
    lines = [f"WebSocket message waiting on a session with credential {req.names[0]}",
             f"Server: {sp['host']} (session {sp['session']})",
             f"Message type: {sp['type']} ({sp['bytes']} bytes, SHA-256 {sp['sha256']})",
             "The whole message, every field as the server will read it (each line after `| `):", "", block(msg), ""]
    if exec_mod.scrub(msg) != msg:
        lines += ["It contains text that looks like a password, token or key, shown in full above.", ""]
    lines.append("Send once sends exactly this message, once. To also allow this type from now on, use the "
                 "approval page.")
    return _ready(req, "\n".join(lines), "Send once")


def _guidance_entry(broker, ent):
    """One guidance entry: the credential, flags, the current and the proposed text. None when the current text
    changed since the agent proposed it (the page asks for a fresh look at a new diff)."""
    name, new = ent["name"], ent["text"]
    cur = (broker.cfg["secrets"].get(name) or {}).get("guidance") or ""
    if (guidance_mod.digest(cur) or "") != ent["base"]:
        return None
    flags = proposals_mod.lint(new)
    lines = [f"== {name}: {len(new)} chars" + (" (removes guidance)" if not new else "")]
    if flags:
        lines.append(f"Flagged: {', '.join(flags)}. These phrases look like they lower a rating or steer the "
                     "classifier. Read the whole text.")
    lines += ["Current guidance:", block(cur) if cur else "(none)", "",
              "Proposed guidance:", block(new) if new else "(empty: removes the guidance)"]
    if ent.get("note"):
        lines += ["", "Agent's note (unverified): " + one_line(ent["note"])]
    return "\n".join(lines)


_STALE = ("The current guidance of a credential changed since the agent proposed this. Open it on the approval "
          "page to read the new difference and pick entries.")


def _guidance(broker, req):
    ents = req.spec["entries"]
    blocks = [_guidance_entry(broker, e) for e in ents]
    if any(b is None for b in blocks):
        return _held(_STALE)
    n = len(ents)
    text = "\n\n".join([f"Guidance proposal: {n} credential{'' if n == 1 else 's'}", proposals_mod.WARNING]
                       + blocks + ["Apply all applies every entry above. To pick entries, use the app's full view or the "
                                    "approval page."])
    return _ready(req, text, f"Apply all {n}", confirm=_guidance_confirm(ents))


def _guidance_confirm(ents):
    """The second question before guidance is changed from the app (the page has no Apply all at all): always
    asked, naming the entries the lint flagged."""
    n = len(ents)
    flagged = [e["name"] for e in ents if proposals_mod.lint(e["text"])]
    q = f"Change the risk guidance of {n} credential{'' if n == 1 else 's'}? Guidance can lower ratings."
    if flagged:
        q += f" Flagged phrases in: {', '.join(flagged)}."
    return q


def _rules(broker, req):
    ents = req.spec["entries"]
    have = set(broker.exec_readonly_entries())
    blocks = []
    for i, ent in enumerate(ents):
        if ent["kind"] == "rule":
            blocks.append(page_text(rulesprop_mod._rule_html(i, ent)).removesuffix("\nApply this one"))
        elif ent["kind"] == "readonly":
            blocks.append("Read-only command: " + page_text(rulesprop_mod._readonly_html(i, ent, have))
                          .removesuffix("\nApply this one"))
        else:
            g = _guidance_entry(broker, ent)
            if g is None:
                return _held(_STALE)
            blocks.append(g)
    n = len(ents)
    head = [f"Policy proposal: {rulesprop_mod.summary(ents)}", rulesprop_mod.WARNING]
    if req.spec.get("note"):
        head.append("Agent's note (unverified): " + one_line(req.spec["note"]))
    tail = (f"Apply all applies all {n} entr{'y' if n == 1 else 'ies'} with the expiry each proposes. To pick "
            "entries or shorten the expiry, use the app's full view or the approval page.")
    forever = sum(1 for e in ents if e["kind"] != "guidance" and e.get("expiry") == "never")
    confirm = (f"Apply all {n}: {rulesprop_mod.summary(ents)}"
               + (f", {forever} never expiring" if forever else "")
               + "? They change what agents may do without asking you.")
    return _ready(req, "\n\n".join(head + blocks + [tail]), f"Apply all {n}", confirm=confirm)


def _plan(broker, req):
    sp = req.spec
    rules = sp["rules"]
    n = len(rules)
    lines = [f"Plan requested by {one_line(req.client['name'])} ({one_line(req.client['id'])})",
             f"Lasts at most {plans_mod._hm(sp['requested_s'])} from approval. If you approve, this client can do "
             "ONLY the following, with no further approval, until then.", ""]
    for i, r in enumerate(rules, 1):
        lines.append(f"{i}. " + page_text("<br>".join(plans_mod.rule_lines(r))))
        lines.append("")
    total = sum(r["max_uses"] for r in rules)
    creds = sorted({r["secret"] for r in rules})
    sites = sorted({r["host"] for r in rules})
    writes = sum(plans_mod.rule_writes(r) for r in rules)
    lines.append(f"Worst case: {total} calls in total, {len(creds)} credential{'' if len(creds) == 1 else 's'}, "
                 f"{len(sites)} site{'' if len(sites) == 1 else 's'}, at most {sp['rate_per_min']} per minute.")
    lines.append(f"Includes changes to data: {'yes (' + str(writes) + ')' if writes else 'no'}. "
                 f"Deletes: {'yes' if any(r['method'] == 'DELETE' for r in rules) else 'no'}. "
                 f"Any-content bodies: {'yes' if any('any' in r['body'] for r in rules) else 'no'}.")
    for c in creds:
        hs = sp.get("surface", {}).get(c)
        if hs is not None:
            lines.append(f"Credential {c} is allowed to reach: {', '.join(hs) if hs else 'nothing'}.")
    lines += ["", "Written by the agent, not verified, not used for any decision:", f"task: {one_line(sp['task'])}"]
    if sp.get("description"):
        lines.append(f"description: {one_line(sp['description'])}")
    lines += [f"Manifest {sp['manifest_hash'][:8]}.", "",
              "No standing approval, Always or timed grant can cover a plan; approve only a plan you expected. "
              "To approve it for less time, use the app's full view or the approval page."]
    confirm = (f"This plan can {'; '.join(sp['flags'])}. Approve anyway?" if sp["tier"] == "high" else None)
    return _ready(req, "\n".join(lines), f"Approve plan: {n} rule{'' if n == 1 else 's'}", confirm=confirm)


def _credential(broker, req):
    if not req.spec.get("ws_change"):
        return None             # a value is typed on the approval page: see entry_url
    from . import credreq as credreq_mod
    what, note = credreq_mod.describe_html(req)
    return _ready(req, page_text(what) + "\n\n" + note, "Apply this setup", confirm=_ws_widen_confirm(req.spec))


_OTHER = object()        # any message type named in neither setup's lists


def _ws_rank(ws, t):
    """What a setup does with message type `t`: 0 refused (deny_send), 1 held for the human (an allow list that does
    not name it), 2 sent without asking. A setup of None (WebSocket off) sends nothing: every type ranks 0."""
    from . import crededitor
    if ws is None:
        return 0
    if t is not _OTHER and t in crededitor.ws_blocked(ws):
        return 0
    allowed = crededitor.ws_allowed(ws)
    return 2 if allowed is None or (t is not _OTHER and t in allowed) else 1


def ws_loosened(before, after):
    """The message types `after` treats more loosely than `before` (refused -> held or sent, held -> sent), compared
    by what each setup does with each type, never by the shape of its lists: a dummy `deny_send` entry that replaces
    a preset's blocks, a type dropped from `deny_send`, a dropped or grown allow list, turning WebSocket on. `None` in
    the result stands for every type neither setup names."""
    from . import crededitor
    named = set()
    for ws in (before, after):
        if ws is not None:
            named.update(crededitor.ws_blocked(ws))
            named.update(crededitor.ws_allowed(ws) or ())
    out = sorted(t for t in named if _ws_rank(after, t) > _ws_rank(before, t))
    if _ws_rank(after, _OTHER) > _ws_rank(before, _OTHER):
        out.append(None)
    return out


def _ws_widen_confirm(sp):
    """The second question before a WebSocket setup change that lets anything through more easily than now (see
    ws_loosened). None when nothing is loosened."""
    loose = ws_loosened(sp.get("ws_before"), sp.get("ws"))
    if not loose:
        return None
    names = [t for t in loose if t is not None]
    parts = []
    if names:
        parts.append(", ".join(names[:5]) + (f" and {len(names) - 5} more" if len(names) > 5 else ""))
    if None in loose:
        parts.append("every other message type")
    return (f"This setup lets more through than now (refused types held or sent, held types sent without asking): "
            f"{'; '.join(parts)}. Apply it anyway?")


_BUILDERS = {"sudo": _sudo, "exec": _exec, "ws_message": _ws_message, "guidance": _guidance, "rules": _rules,
             "plan": _plan, "credential": _credential}


def review(broker, req):
    """The `Review` an app approval of `req` needs, or None when its kind needs none (or, for a credential request,
    when only the approval page can take its value)."""
    fn = _BUILDERS.get(req.mode)
    if fn is None:
        return None
    try:
        return fn(broker, req)
    except (KeyError, TypeError, ValueError, AttributeError):
        return _held("This request cannot be shown in the app. Open it on the approval page.")


def needs_value(req):
    """A credential request whose value the human types on the approval page (the app only opens that page)."""
    return req.mode == "credential" and not req.spec.get("ws_change")


def entry_url(broker, req):
    return f"{broker.cfg['approve_base_url'].rstrip('/')}/credential/{req.id}"


def decide_kwargs(broker, req, confirmed):
    """The `decide_via` arguments of an app approval of a reviewed request: the page's choices, at their most
    literal. Returns (kwargs, None) or (None, http status) when it cannot be approved this way."""
    sp = req.spec
    if req.mode == "exec" and sp.get("host_state"):
        return {"exec_host": "once"}, None
    if req.mode == "guidance":
        return {"apply": list(range(len(sp["entries"])))}, None
    if req.mode == "rules":
        return {"proposal": {"all": True, "expiry": ""}}, None
    if req.mode == "plan":
        return {"plan": {"granted_s": sp["requested_s"], "confirmed": bool(confirmed)}}, None
    if req.mode == "credential":
        final, secret, errs, _ = broker._credential_check(req, {})
        if errs:
            return None, 409
        return {"credential": (final, secret)}, None
    return {}, None
