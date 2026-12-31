"""The approval prompt's four facts (design v2): what every notification, card and app leads with.

1. **credential**: the credential name ("komodo", or "komodo + 1 more").
2. **description**: one sentence saying what the agent is trying to do. The model's description when there is one and
   the kind may show it, else a line built here by code (`code_line`). Kinds whose agent-written text the broker never
   shows (credential, plan, guidance, rules, sudo, session, ws_message) always use the code-built line. A model
   description is labelled AI-written wherever it appears (`ai` is True).
3. **risk**: the broker's rating ("low", "medium", "high"; None while unrated).
4. **machine**: the machine asking: the verified client name, and the machine list's name for its address when that
   says more ("sheridan-dev-box", "homebot (nas)").

`short` is the description cut at a word to fit a banner (90 characters); `description` is the long form (200).
Neither ever carries a fingerprint, a full URL or a script body.

`GrantPrefs` remembers the last "Allow for" duration each approver chose (any channel), so the next prompt's button
offers it ("Allow 1 hr"). It is a convenience, not policy: the broker still checks every grant it is asked for.
"""
import json
import os
import threading
import urllib.parse

from . import execmode as exec_mod
from . import sudomode as sudo_mod
from . import tlspin as tlspin_mod

SHORT_MAX = 90
LONG_MAX = 200
TITLE_MAX = 32
DEFAULT_MINUTES = 30
NO_AGENT_TEXT = frozenset({"credential", "plan", "guidance", "rules", "sudo", "session", "ws_message"})


def clip_middle(text, n):
    """`text` at most `n` characters, the middle replaced by "…" (a path keeps its start and its end)."""
    text = str(text or "")
    if len(text) <= n:
        return text
    head = (n - 1) // 2
    return text[:head] + "…" + text[len(text) - (n - 1 - head):]


def cut_words(text, n):
    """`text` at most `n` characters, cut at a word with "…"."""
    text = " ".join(str(text or "").split())
    if len(text) <= n:
        return text
    cut = text[:n - 1]
    sp = cut.rfind(" ")
    return (cut[:sp] if sp > n // 2 else cut).rstrip(" ,;:.") + "…"


def credential_label(names):
    names = list(names or [])
    if not names:
        return ""
    return names[0] + (f" + {len(names) - 1} more" if len(names) > 1 else "")


def fmt_minutes(m):
    """30 -> "30 min", 60 -> "1 hr", 240 -> "4 hr", 90 -> "90 min"."""
    return f"{m // 60} hr" if m >= 60 and m % 60 == 0 else f"{m} min"


def _service_path(url):
    u = urllib.parse.urlsplit(str(url or ""))
    host = (u.hostname or "").split(".")[0] or "the service"
    return host, clip_middle(u.path or "/", 60)


def _json_op(spec):
    """The body's `type`/`op`/`action` field when the body is a small JSON object, shown as code: " (type=`x`)"."""
    body = spec.get("body")
    if not isinstance(body, str) or len(body) > 65536:
        return ""
    try:
        obj = json.loads(body)
    except ValueError:
        return ""
    if isinstance(obj, dict):
        for k in ("type", "op", "action"):
            v = obj.get(k)
            if isinstance(v, str) and v.isprintable() and 0 < len(v) <= 40 and "`" not in v:
                return f" ({k}=`{v}`)"      # quoted as the request's own value, never read as a description
    return ""


def code_line(req, machine=None):
    """What the request does, in one sentence built from the request alone (never agent prose)."""
    sp, m = req.spec or {}, req.mode
    cred = credential_label(req.names)
    if m == "http":
        svc, path = _service_path(sp.get("url"))
        meth = str(sp.get("method") or "GET").upper()
        if sp.get("store_as"):
            return f"Create a new credential from {svc}: {path}"
        if meth in ("GET", "HEAD"):
            return f"Read {svc}: {path}"
        if meth == "DELETE":
            return f"Delete {path} on {svc}"
        return f"Send {meth} to {svc}: {path}{_json_op(sp)}"
    if m == "session":
        hosts = sp.get("hosts") or []
        svc = (hosts[0].split(".")[0] if hosts else "the service")
        if sp.get("kind") == "ws":
            return f"Open a WebSocket session to {svc}, up to {sp.get('max_calls')} frames"
        return f"Open a session to {svc}: {', '.join(sp.get('methods') or [])}, up to {sp.get('max_calls')} calls"
    if m == "ws_message":
        host = str(sp.get("host") or "the service").split(".")[0]
        return f"Send a {sp.get('type') or 'WebSocket'} message to {host}"
    if m == "env":
        paths = sp.get("script_paths") or []
        prog = (os.path.basename(paths[0]) if paths else " ".join(str(a) for a in (sp.get("argv") or [])[:2]))
        return f"Give {cred} to {'a script: ' if paths else ''}{clip_middle(prog, 50)}"
    if m == "exec":
        where = f"{sp['machine']} ({sp['host']})" if sp.get("machine") else sp.get("host")
        lead = "Host key changed for {where}: run".format(where=where) if sp.get("host_state") == "changed" else "Run"
        if "script" in sp:
            sc = sp["script"] if isinstance(sp.get("script"), dict) else {}
            lines = str(sc.get("text") or "").rstrip("\n").count("\n") + 1
            interp = os.path.basename(str(sc.get("interpreter") or "")) or "shell"
            what = f"a {interp} script ({lines} line{'' if lines == 1 else 's'})"
        else:
            what = "`" + clip_middle(exec_mod.scrub(exec_mod.display_text(sp)), 60) + "`"
        return f"{lead} {what} on {where} as {sp.get('user')}"
    if m == "ssh_sign":
        return ((sp.get("ssh") or {}).get("headline") or "Sign in over SSH").split("\n")[0]
    if m == "sudo":
        cmd = clip_middle(sudo_mod.display_text(sp.get("argv") or []), 60)
        return f"Run `{cmd}` as root{f' on {machine}' if machine else ''}"
    if m == "store":
        if sp.get("hosts_after") is not None:
            return f"Change the allowed hosts of {cred}"
        if sp.get("tls_change") is not None:
            return tlspin_mod.headline(cred, sp["tls_change"])
        return f"Save a new value for {cred}" + (f" ({sp['field']})" if sp.get("field") else "")
    if m == "credential":
        if sp.get("kind") == "oauth2":
            return f"Sign in to add the OAuth credential {cred} (you enter the client secret)"
        kind = "login" if sp.get("kind") == "login" else "token"
        return (f"Replace the {kind} for {cred} (you type the value)" if sp.get("replace")
                else f"Add a new {kind} for {cred} (you type the value)")
    if m == "plan":
        return f"Approve a plan: {len(sp.get('rules') or [])} rules for {req.client['name']}"
    if m == "guidance":
        return f"Change risk guidance for {len(sp.get('entries') or [])} credentials"
    if m == "rules":
        return f"Change policy: {len(sp.get('entries') or [])} entries"
    return f"Use {cred}" if cred else "Approve a request"


def machine_of(req):
    """The machine asking: the verified client name, plus the machine list's name for its address when different."""
    client = (getattr(req, "client", None) or {}).get("name") or ""
    peer_name = getattr(req, "peer_name", None)
    if not client:
        return peer_name or getattr(req, "peer", None) or client or "an unknown machine"
    if peer_name and peer_name.lower() not in client.lower():     # "nas-agent" already says "nas"
        return f"{client} ({peer_name})"
    return client


def facts(req, default_minutes=DEFAULT_MINUTES):
    """The four facts and their short/long forms for `req` (see the module docstring)."""
    machine = machine_of(req)
    risk = (req.risk or {}).get("level") if req.mode != "plan" else None
    ai = (bool(req.summary) and req.mode not in NO_AGENT_TEXT and req.mode != "ssh_sign"
          and (req.spec or {}).get("tls_change") is None)      # a TLS pin change always reads as code says it
    long_text = req.summary if ai else code_line(req, machine)
    return {"credential": credential_label(req.names), "machine": machine, "risk": risk, "ai": ai,
            "description": cut_words(long_text, LONG_MAX), "short": cut_words(long_text, SHORT_MAX),
            "default_minutes": default_minutes}


def risk_word(risk):
    return {"low": "Low risk", "medium": "Medium risk", "high": "⚠︎ High risk"}.get(risk, "Unrated")


def push_title(f):
    """Web push / Linux title: "{credential} · {Risk} risk", at most TITLE_MAX characters (the name clipped)."""
    tail = " · " + risk_word(f["risk"])
    return clip_middle(f["credential"] or "Approval", max(8, TITLE_MAX - len(tail))) + tail


def push_body(f):
    """The banner text. A model-written description is marked "AI:" (it was written from agent-influenced text and
    sits next to the approve buttons); a code-built line is not."""
    return f"{'AI: ' if f.get('ai') else ''}{f['short']} From {f['machine']}."


class GrantPrefs:
    """{approver: minutes}: the last "Allow for" duration each approver chose. A small JSON file (mode 0600) beside
    the audit log; a missing or broken file means the default. Thread safe."""

    def __init__(self, path):
        self.path = path
        self._lock = threading.Lock()
        self._data = {}
        try:
            if not path:
                raise OSError("no file")
            with open(path, encoding="utf-8") as fh:
                raw = json.load(fh)
            if isinstance(raw, dict):
                self._data = {str(k)[:120]: int(v) for k, v in raw.items()
                              if isinstance(v, int) and not isinstance(v, bool) and 0 < v <= 7 * 24 * 60}
        except (OSError, ValueError):
            pass

    def minutes(self, user, offered=()):
        """The approver's last duration if it is still offered, else DEFAULT_MINUTES (or the nearest offered)."""
        with self._lock:
            m = self._data.get(str(user or ""))
        offered = list(offered or ())
        if m and (not offered or m in offered):
            return m
        if not offered or DEFAULT_MINUTES in offered:
            return DEFAULT_MINUTES
        return min(offered, key=lambda x: abs(x - DEFAULT_MINUTES))

    def remember(self, user, minutes):
        if not user or not isinstance(minutes, int) or minutes <= 0:
            return
        with self._lock:
            if self._data.get(user) == minutes:
                return
            self._data[str(user)[:120]] = minutes
            data = dict(self._data)
        if not self.path:
            return
        tmp = f"{self.path}.tmp{os.getpid()}"
        try:
            fd = os.open(tmp, os.O_WRONLY | os.O_CREAT | os.O_TRUNC, 0o600)
            with os.fdopen(fd, "w") as fh:
                json.dump(data, fh)
            os.replace(tmp, self.path)
        except OSError:
            pass        # a preference: losing it costs a tap, never access
