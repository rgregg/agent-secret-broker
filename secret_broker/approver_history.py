"""Request history for the approver apps: what the approval site's History list and its detail pop-over show,
as plain JSON for the iPhone app.

- `GET /v1/approver/history?limit=N` lists the newest finished requests (default 20, at most 100), newest first,
  each as `row_view`: the credentials, mode, a one-line `what`, the outcome, when it was asked and decided, who
  decided and what the approval covered.
- `GET /v1/approver/history/request?id=ID` is one of them in full (`detail_view`): the row, a list of labelled
  `fields` (the pop-over's facts: request, command or script, host, client, risk, decision, times), the retained
  request details where the broker still keeps them, and the timeline of audit events.

Both read `History` (the audit log folded per request), so they carry nothing the pop-over does not: never a
value, a URL's query string, a purpose text or a proposal's text. Everything in them that a client supplied is
cleaned of control and invisible characters and capped. Auth is the rest of the approver API's: the OIDC bearer
token (`approver_api.handle`).
"""
from . import approver_api as api_mod
from . import downloads as downloads_mod
from . import request_details as details_mod
from . import execmode as exec_mod
from . import standing as standing_mod
from . import sudomode as sudo_mod

LIST_DEFAULT, LIST_MAX = 20, 100
TEXT_MAX = api_mod.TEXT_MAX
FIELD_MAX = 60              # labelled facts per detail
TIMELINE_MAX = 60

CHANNEL_LABEL = {"dashboard": "the approval site", "push": "a browser push notification", "ha": "Home Assistant",
                 "link": "an approval link", "telegram": "Telegram", "app": "the approver app", "yolo": "YOLO mode"}
MODE_LABEL = {"http": "web request", "env": "run with secret", "store": "store credential", "ssh_sign": "ssh signing",
              "guidance": "guidance proposal", "rules": "policy proposal", "credential": "credential request",
              "plan": "plan", "session": "session", "sudo": "root command", "exec": "remote command",
              "ws_message": "WebSocket message"}


def _c(s, limit=TEXT_MAX):
    return api_mod.clean(s, limit) if s is not None else None


def what(r):
    """The History list's one line for a request row (the approval site's wording)."""
    mode = r["mode"]
    if mode == "http":
        w = f"{r['method'] or ''} {r['url'] or ''}".strip()
        return w + (f" ({downloads_mod.MARK})" if r.get("download") else "")
    if mode == "store":
        if r.get("tls_mode"):
            return "stop pinning TLS" if r["tls_mode"] == "ca" else "change TLS pin"
        return ("change allowed hosts" if r.get("hosts_added") or r.get("hosts_removed")
                else f"{r['op'] or 'store'} credential")
    if mode == "ssh_sign":
        return r.get("ssh_headline") or r.get("ssh_what") or "ssh signature"
    if mode == "credential":
        return "credential request"
    if mode == "sudo":
        return "run as root: " + sudo_mod.display_text(r.get("argv") or [])[:100]
    if mode == "exec":
        if r.get("script_digest"):
            return f"run a script on {r.get('exec_host') or '?'}"
        return f"run on {r.get('exec_host') or '?'}: " + sudo_mod.display_text(r.get("argv") or [])[:100]
    if mode == "plan":
        return "plan"
    if mode == "session":
        return ("WebSocket session for " if r.get("session_kind") == "ws" else "http session for ") + ", ".join(r["names"])
    if mode == "rules":
        return "policy proposal"
    if mode == "ws_message":
        return "WebSocket message " + str(r.get("message_type") or "")
    if mode == "guidance":
        return f"guidance proposal ({len(r['names'])} credential{'' if len(r['names']) == 1 else 's'})"
    return "env"


def _first(evs, *names):
    return next((x for x in evs if x["event"] in names), None)


def _last(evs, *names):
    return next((x for x in reversed(evs) if x["event"] in names), None)


def _left(s, when=""):
    if not isinstance(s, int) or isinstance(s, bool):
        return ""
    return (f", {s // 60} min left{when}" if s >= 60 else f", under a minute left{when}")


def decision(r, evs):
    """-> {"by", "channel", "scope", "at"}: who decided (a person, a rule, a grant, YOLO mode, nobody), on which
    channel, what the approval covered, and when (unix seconds). Plain text; any of them may be None."""
    final, decided = _last(evs, "approved", "denied", "expired", "failed"), _first(evs, "decided")
    at = (decided or final or {}).get("ts")
    if r["via"] == "policy":
        if r.get("rule_id"):
            used = _first(evs, "ssh_rule_used") or {}
            by = (f"standing SSH rule: {used.get('account') or '?'}@{used.get('rule_host') or '?'}, "
                  f"rule {str(r['rule_id'])[:16]}")
        elif r.get("rule_name"):
            which = "Policies rule" if r.get("decision_source") == "ui_rule" else "configuration rule"
            by = f'{which} "{r["rule_name"]}"'
        elif r.get("plan_id"):
            by = f"plan {str(r['plan_id'])[:8]}" + _left(r.get("plan_left_s"))
        elif r.get("grant_id"):
            used = _first(evs, "grant_used") or {}
            by = (standing_mod.decided_by(used.get("kind") or "timed", used.get("grant_minutes"), r.get("mode"),
                                          used.get("scope"), used.get("grant_kind"))
                  + _left((final or {}).get("grant_left_s"), " when used") + f", grant {str(r['grant_id'])[:8]}")
        else:
            am = (final or {}).get("auto_max")
            by = "policy" + (f", auto-approve limit: {am}" if am else "")
        return {"by": by, "channel": None, "scope": "auto-approved, nobody was asked", "at": at}
    if decided:
        channel = decided.get("channel")
        if channel == "yolo" or decided.get("yolo"):
            by = "YOLO mode" + (f" (turned on by {decided['yolo_by']})" if decided.get("yolo_by") else "")
            return {"by": by, "channel": CHANNEL_LABEL["yolo"], "scope": "approved without asking (YOLO mode)",
                    "at": at}
        return {"by": decided.get("approver") or None, "channel": CHANNEL_LABEL.get(channel, channel),
                "scope": scope(decided), "at": at}
    if r["outcome"] == "expired":
        return {"by": None, "channel": None, "scope": "nobody answered: it expired", "at": at}
    return {"by": r.get("approver"), "channel": None, "scope": None, "at": at}


def scope(decided):
    """What a person's decision covered, from its `decided` event."""
    if decided.get("decision") != "approve":
        return "denied"
    if decided.get("ssh_rule_requested"):
        return "always, for this server"
    if decided.get("always_kind"):
        kind = standing_mod.GRANT_KIND_WORDS.get(decided.get("always_kind"))
        return "always" + (f": {kind}" if kind else "")
    if decided.get("always_requested"):
        return "always, for this script" if decided.get("always_bound") == "script" else "always (a standing rule)"
    minutes = decided.get("grant_minutes")
    if isinstance(minutes, (int, float)) and not isinstance(minutes, bool) and minutes > 0:
        kind = standing_mod.GRANT_KIND_WORDS.get(decided.get("grant_kind"))
        return f"for {int(minutes)} min" + (f": {kind}" if kind else "")
    return "once"


def row_view(r, evs):
    """One History row for the app (plain text, cleaned)."""
    d = decision(r, evs)
    risk = r.get("risk") if r.get("risk") in ("low", "medium", "high", "critical") else None
    return {
        "id": r["id"],
        "mode": r["mode"],
        "mode_label": MODE_LABEL.get(r["mode"], r["mode"]),
        "credentials": [_c(n, 200) for n in r["names"]],
        "what": _c(what(r), 300),
        "outcome": r["outcome"],
        "error": _c(r.get("error")),
        "risk": risk,
        "client": {"name": _c(r.get("client_name"), 200), "id": _c(r.get("client_id"), 200)},
        "summary": _c(r.get("summary"), api_mod.SUMMARY_MAX),
        "requested": r["ts"],
        "decided": d["at"],
        "decided_by": _c(d["by"], 300),
        "channel": d["channel"],
        "scope": d["scope"],
    }


def _fields(r, evs):
    """[{"label", "value", "code"?}]: the pop-over's facts, plain text. `code` marks a command, script or URL."""
    out = []

    def add(label, value, code=False):
        if value in (None, "", []):
            return
        if isinstance(value, list):
            value = ", ".join(str(x) for x in value)
        out.append({"label": label, "value": _c(str(value)), **({"code": True} if code else {})})
    mode = r["mode"]
    if mode == "http":
        add("Request", f"{r['method'] or ''} {r['url'] or ''}".strip()
            + (f" ({downloads_mod.MARK})" if r.get("download") else ""), code=True)
        used = _first(evs, "session_used")
        if used:
            add("Released by", f"http session {used.get('session')} (no prompt; call {used.get('calls')} of "
                f"{used.get('max_calls')})")
    elif mode == "env":
        add("Command", " ".join(r["argv"] or []), code=True)
        for s in r.get("scripts") or []:
            add("Script", f"{s['path']} ({s['size']} bytes, sha256 {s['sha']})", code=True)
    elif mode == "store":
        add("Operation", f"{r['op'] or 'store'} credential")
        add("Vault item", r["item"])
        add("Field", r["field"])
        add("Key", r["key"])
        add("Allowed hosts", r["hosts"] or [])
        add("Hosts added", r.get("hosts_added") or [])
        add("Hosts removed", r.get("hosts_removed") or [])
        if r.get("tls_mode"):
            add("TLS", "stop pinning; verify the certificate chain" if r["tls_mode"] == "ca" else "change the pin")
            add("Pinned before", ["sha256:" + f for f in r.get("pins_before") or []] or ["none"])
            add("Pinned after", ["sha256:" + f for f in r.get("pins_after") or []] or ["none"])
    elif mode == "sudo":
        req_ev = _first(evs, "requested") or {}
        argv = r.get("argv") or []
        cmd = sudo_mod.display_text(argv) if argv else None
        if cmd and (req_ev.get("argc") or 0) > len(argv):
            cmd += f"  ... ({req_ev['argc']} words in all; the history keeps the first {len(argv)})"
        add("Command (as root)", cmd, code=True)
        add("Directory", req_ev.get("cwd"), code=True)
        add("Asked by local user", req_ev.get("invoker"))
    elif mode == "exec":
        req_ev, fin = _first(evs, "requested") or {}, _last(evs, "exec_finished") or {}
        add("Host", r.get("exec_host"))
        add("Account", req_ev.get("account"))
        add("Port", req_ev.get("port"))
        if r.get("script_digest"):
            add("Script", f"{req_ev.get('interpreter') or 'sh'} script, {req_ev.get('script_len')} bytes, "
                f"sha256 {r['script_digest']}")
        else:
            add("Command", exec_mod._shown(" ".join(r.get("argv") or [])), code=True)
        add("Exit status", fin.get("exit_code"))
        add("Failure", fin.get("label"))
    elif mode == "credential":
        req_ev, st = _first(evs, "requested") or {}, _last(evs, "stored") or {}
        add("Kind", req_ev.get("cred_kind"))
        add("Suggested hosts", req_ev.get("hosts") or [])
        add("Allowed hosts", (st.get("hosts") or []) if st else None)
    elif mode == "plan":
        rq, iss = _first(evs, "requested") or {}, _first(evs, "plan_issued") or {}
        add("Rules", rq.get("plan_rules"))
        add("Tier", rq.get("plan_tier"))
        add("Granted", f"{iss['granted_s'] // 60} min" if isinstance(iss.get("granted_s"), int) else None)
    elif mode == "session":
        req_ev = _first(evs, "requested") or {}
        opened = _first(evs, "session_opened") or _first(evs, "ws_session_opened") or {}
        add("Hosts", req_ev.get("hosts") or [])
        add("Methods", opened.get("methods") or [])
        add("Time limit", f"{opened['ttl_s']} s from approval" if opened.get("ttl_s") else None)
        add("Call cap", opened.get("max_calls") or opened.get("max_frames"))
    elif mode == "ws_message":
        add("Message type", r.get("message_type"))
    elif mode == "ssh_sign":
        add("Connection", r.get("ssh_headline"))
        add("Signing", r.get("ssh_what"))
        add("Key fingerprint", (_first(evs, "ssh_signed") or {}).get("ssh_fingerprint"), code=True)
        for line in (_first(evs, "requested") or {}).get("host_lines") or []:
            k, sep, v = str(line).partition(": ")
            add(k if sep else "Server", v if sep else line)
    used = r.get("aliases_used")
    if used:
        add("Requested as", ", ".join(f"{a} (a former name of {c})" for a, c in sorted(used.items())))
    add("Source (claimed by the client)", r.get("source"))
    if r.get("risk_reasons"):
        add("Why this rating", "; ".join(str(x) for x in r["risk_reasons"]))
    if r.get("late_rating"):
        add("Rated later", f"{r['late_rating']} (it did not change how the request was handled)")
    esc = _first(evs, "escalated")
    if esc:
        add("Auto-approve", esc.get("reason"))
    run = _first(evs, "http_executed")
    if run:
        add("Upstream HTTP status", run.get("upstream_status"))
    return out[:FIELD_MAX]


def displayable(v, ascii_only=False, depth=0):
    """A retained or pending `details` structure as the approval site shows it: bidi controls and zero-width
    characters in every string replaced by `?` (request_details.html), and with `ascii_only` (a remote command and its
    output, execmode.retained_html) every non-ASCII character as <U+XXXX> so a look-alike cannot pass for ASCII.
    Tab and newline are kept. Containers nested deeper than 8 are dropped."""
    if isinstance(v, str):
        v = details_mod._INVIS.sub("?", v)
        if ascii_only:
            v = "".join(ch if ord(ch) < 128 else f"<U+{ord(ch):04X}>" for ch in v)
        return v
    if depth > 8:
        return None
    if isinstance(v, dict):
        return {k: displayable(x, ascii_only, depth + 1) for k, x in v.items() if isinstance(k, str)}
    if isinstance(v, (list, tuple)):
        return [displayable(x, ascii_only, depth + 1) for x in v]
    return v if isinstance(v, (bool, int, float)) or v is None else None


def _retained(broker, r):
    """The request details the broker still keeps for a finished request, in the pending list's `details` shape
    (http: the masked view; env: {"scripts": [...]}; exec: {"exec": {...}}), and a note when they are gone."""
    if broker.details is None or not (r["mode"] in ("http", "exec") or (r["mode"] == "env" and r["scripts"])):
        return None, None
    rec, state = broker.details.get(r["id"])
    if state == "ok" and isinstance(rec, dict):
        if r["mode"] == "http":
            return displayable(rec), None
        if r["mode"] == "exec" and isinstance(rec.get("exec"), dict):
            ex = displayable(rec["exec"], ascii_only=True)
            for k in ("presented_fp", "pinned_fp"):     # as execmode.fp_html: only a well-formed SHA256:... value
                if k in ex and not (isinstance(ex[k], str) and exec_mod._FP_RE.fullmatch(ex[k])):
                    ex[k] = None
            return {"exec": ex}, None
        if r["mode"] == "env" and rec.get("scripts"):
            return {"scripts": displayable(rec["scripts"])}, None
    days = broker.details_cfg["retention_days"]
    return None, f"Request details are kept for {days} day{'' if days == 1 else 's'} and are no longer available."


def _finished(broker):
    pend = broker.open_ids()
    return pend, [r for r in broker.history.rows(pend) if r["outcome"] != "pending"]


def list_view(broker, limit):
    """`{"requests": [row_view...], "total"}`: the newest `limit` finished requests, newest first."""
    pend, rows = _finished(broker)
    out = []
    for r in rows[:limit]:
        _row, evs = broker.history.detail(r["id"], pend)
        out.append(row_view(r, evs or []))
    return {"requests": out, "total": len(rows)}


def detail_view(broker, rid):
    """-> (status, body) for one finished request."""
    pend = broker.open_ids()
    row, evs = broker.history.detail(rid, pend)
    if row is None:
        return 404, {"error": "not found"}
    if rid in pend or row["outcome"] == "pending":
        return 409, {"error": "still waiting"}
    details, note = _retained(broker, row)
    view = row_view(row, evs)
    view["fields"] = _fields(row, evs)
    view["details"] = details
    view["details_note"] = note
    view["timeline"] = [{"event": x["event"], "ts": x.get("ts")} for x in evs[:TIMELINE_MAX]]
    return 200, view
