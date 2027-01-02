"""Read-only admin views for agents: `GET /v1/admin` and `GET /v1/admin/<view>` on the client listener.

See docs/proposals/agent-read-only-admin.md (approved 2027-01-01). The rule this module keeps:

    An agent view may contain only facts fixed before any approval decision is made, or that do not depend on one.

So there is nothing here about notifications or their delivery, approvals, denials, expiries, waiting requests,
releases or upstream results, and nothing about approval policy, risk, grants, rules, YOLO, guidance or approver
presence. Those stay on the approval site.

This module never receives the Broker. The broker builds a SNAPSHOT for one call (`Broker.admin_snapshot`, in
adminsnap.py): plain dicts and lists. `project()` then keeps exactly the fields listed in VIEWS (an allowlist as
data, like audit_api.WHITELIST: a field that is not listed is dropped) and `parse()` validates the path and query.
`Rollup` keeps the daily counts view 4 reads, fed from the audit events as they are logged.
"""
import json
import os
import re
import threading
import time
from collections import deque

from . import clock as clock_mod

PREFIX = "/v1/admin"
VIEW_NAMES = ("clients", "broker", "credentials", "failures")
MAX_DAYS = 30
DEFAULT_DAYS = 7
RATE_LIMIT = (30, 600)          # calls per client per window (seconds): every authenticated admin call counts
BODY_CAP = 256 * 1024
RING = 50                       # recent admin reads kept per client for the Clients tab
HOURS = (8, 168)                # the only durations the human can choose (0 turns it off)
MODES = ("http", "env", "session")      # modes whose validation runs before any policy (see the proposal)
NAMES_PER_DAY = 1000            # distinct client / credential names kept per day in view 4; the rest are "(other)"

# -- the allowlist -------------------------------------------------------------------------------------------
_S, _I, _B, _L, _N = "str", "int", "bool", "strlist", "nullable_str"

CLIENT_ROW = {"name": _S, "state": _S, "version": _S, "kind": _S, "outdated": "tri", "last_seen": _N, "last_source": _S,
              "claim_unverified": _S, "created": _S, "self": _B}
CRED_ROW = {"name": _S, "kind": _S, "vars": _L, "allowed_hosts": _L, "tls_pins": _L, "ssh_fingerprint": _N}
FEATURES = ("ha_hook", "ssh", "webpush_actions", "guidance_proposals", "credential_requests", "sudo", "exec",
            "plans", "client_enrollment", "http_sessions", "ws_sessions")
VIEWS = {
    "index": {"enabled": _B, "views": _L},
    "clients": {"threshold": _N, "clients": ("rows", CLIENT_ROW)},
    "broker": {"version": _S, "build_time": _S, "started_at": _S, "uptime_s": _I, "latest_client_version": _N,
               "backend_type": _S, "notify": _L, "features": ("flags", FEATURES), "client_list": _S},
    "credentials": {"credentials": ("rows", CRED_ROW)},
    "failures": {"available": _B, "through": _N, "days": _I,
                 "by_client": ("rows", {"day": _S, "client": _S, "classes": "counts"}),
                 "by_credential": ("rows", {"day": _S, "credential": _S, "classes": "counts"}),
                 "auth": ("rows", {"day": _S, "client_auth_failed": _I, "client_disabled_denied": _I})},
}

_TXT = re.compile(r"[\x20-\x7e]*")


def _clean(v, n=200):
    return v[:n] if isinstance(v, str) and _TXT.fullmatch(v) else None


def _value(kind, v):
    if kind == _S:
        return _clean(v) or ""
    if kind == _N:
        return None if v is None else _clean(v)
    if kind == _I:
        return v if isinstance(v, int) and not isinstance(v, bool) else 0
    if kind == _B:
        return v is True
    if kind == "tri":
        return v if isinstance(v, bool) else None
    if kind == _L:
        return [x for x in (_clean(i) for i in (v or [])[:200]) if x is not None]
    if kind == "counts":
        return {c: n for c, n in sorted((v or {}).items())
                if c in CLASSES and isinstance(n, int) and not isinstance(n, bool)}
    raise ValueError(kind)


def project(view, snap):
    """The response body for `view`: exactly the fields VIEWS lists, cleaned. Anything else in `snap` is dropped."""
    out = {"view": view, "generated_at": time.strftime("%Y-%m-%dT%H:%M:%SZ", time.gmtime())}
    for field, kind in VIEWS[view].items():
        v = snap.get(field)
        if isinstance(kind, tuple) and kind[0] == "rows":
            out[field] = [{k: _value(rk, (r or {}).get(k)) for k, rk in kind[1].items()} for r in (v or [])]
        elif isinstance(kind, tuple) and kind[0] == "flags":
            out[field] = {k: (v or {}).get(k) is True for k in kind[1]}
        else:
            out[field] = _value(kind, v)
    return out


def encode(body):
    """(JSON bytes of at most BODY_CAP, the body actually sent). A view 4 body that is too big drops whole days,
    oldest first, from all three series together, and says `truncated: true`; any other view that big is refused
    (Refused 500) rather than sent cut."""
    raw = json.dumps(body).encode()
    if len(raw) <= BODY_CAP:
        return raw, body
    series = ("by_client", "by_credential", "auth")
    if body.get("view") != "failures" or not all(isinstance(body.get(k), list) for k in series):
        raise Refused(500, "too_large", "this admin view is too large to send")
    body = dict(body, truncated=True)
    days = sorted({r.get("day") for k in series for r in body[k]})
    while len(raw) > BODY_CAP and days:
        oldest = days.pop(0)
        for k in series:
            body[k] = [r for r in body[k] if r.get("day") != oldest]
        raw = json.dumps(body).encode()
    if len(raw) > BODY_CAP:
        raise Refused(500, "too_large", "this admin view is too large to send")
    return raw, body


# -- path and query ------------------------------------------------------------------------------------------
class Refused(Exception):
    """(http status, reason class, fixed message)."""

    def __init__(self, status, reason, message):
        super().__init__(message)
        self.status, self.reason, self.message = status, reason, message


def is_admin_path(path):
    return path == PREFIX or path.startswith(PREFIX + "/")


def parse(path, query):
    """(view, params) for a GET. `view` is "index" for /v1/admin. Refused(404 view | 400 query) otherwise."""
    view = "index" if path == PREFIX else path[len(PREFIX) + 1:]
    if path != PREFIX and view not in VIEW_NAMES:      # "index" is only the bare prefix, never /v1/admin/index
        raise Refused(404, "view", "no such admin view")
    allowed = {"credentials": ("name",), "failures": ("days",)}.get(view, ())
    params = {}
    if query:
        if not query.isascii():
            raise Refused(400, "query", "bad query")
        for part in query.split("&"):
            k, sep, v = part.partition("=")
            if not sep or k not in allowed or k in params:
                raise Refused(400, "query", "bad query")
            params[k] = v
    if "days" in params:
        if not re.fullmatch(r"[0-9]{1,2}", params["days"]) or not 1 <= int(params["days"]) <= MAX_DAYS:
            raise Refused(400, "query", f"days is a whole number from 1 to {MAX_DAYS}")
        params["days"] = int(params["days"])
    if "name" in params and not re.fullmatch(r"[A-Za-z0-9_.-]{1,64}", params["name"]):
        raise Refused(404, "not_found", "no such credential")
    return view, params


# -- view 4: input failures ----------------------------------------------------------------------------------
# A `rejected` reason counts only when it matches an entry here: each one is raised by request validation before
# any approval policy is read (tests/test_admin_api.py pins every entry to a real raise site). Everything else is
# not counted at all, deny by default (denial cooldowns, pending and session caps, plan policy, internal-secret
# refusals that say anything but "unknown secret name", and any text this table does not know).
VALIDATION = (
    (re.compile(r"unknown secret name"), "unknown_credential"),        # a PREFIX: both unhealthy-backend suffixes
    (re.compile(r"bad url\Z"), "bad_url"),
    (re.compile(r"host \S+ is not allowed for "), "host_not_allowed"),
    (re.compile(r"that port is not allowed for this host"), "host_not_allowed"),
    (re.compile(r"body_b64 is not valid base64\Z"), "bad_body"),
    (re.compile(r"send body or body_b64, not both\Z"), "bad_body"),
    (re.compile(r"placeholder \S+ not provided by requested secrets\Z"), "unknown_var"),
    (re.compile(r"\S+ and \S+ both define \S+; request them separately\Z"), "var_conflict"),
    (re.compile(r"an ssh key can only be used to sign"), "wrong_kind"),
)
CLASSES = frozenset(c for _, c in VALIDATION)


def classify(reason):
    if not isinstance(reason, str):
        return None
    for rx, cls in VALIDATION:
        if rx.match(reason):
            return cls
    return None


def _day(ts):
    return time.strftime("%Y-%m-%d", time.gmtime(ts))


class Rollup:
    """Daily counts for view 4, in memory. `feed(event, fields, ts)` is called for every audit event as it is
    logged (cheap: one small lock, a few dict updates; it never touches a file). `backfill(path, before_seq)`
    reads the tail of the audit log once at startup, in a background thread, for the records logged before this
    process started; until it finishes the view says `available: false`. Days older than MAX_DAYS + 1 are dropped."""

    WINDOW_BYTES = 64 * 1024 * 1024
    MAX_LINES = 2_000_000

    def __init__(self, clock=clock_mod.now):
        self.clock = clock
        self._lock = threading.Lock()
        self._days = {}             # day -> {"client": {name: {cls: n}}, "cred": {name: {cls: n}}, "auth": {k: n}}
        self.available = False

    def feed(self, event, fields, ts=None):
        if event == "rejected":
            if fields.get("mode") not in MODES:
                return
            cls = classify(fields.get("reason"))
            if cls is None:
                return
            client = fields.get("client_name")
            names = fields.get("names")
            cred = names[0] if isinstance(names, list) and len(names) == 1 and isinstance(names[0], str) else None
        elif event in ("client_auth_failed", "client_disabled_denied"):
            cls = client = cred = None
        else:
            return
        day = _day(self.clock() if ts is None else ts)
        with self._lock:
            d = self._days.get(day)
            if d is None:
                d = self._days[day] = {"client": {}, "cred": {}, "auth": {}}
                self._trim_locked()
            if cls is None:
                extra = fields.get("suppressed")
                extra = extra if isinstance(extra, int) and not isinstance(extra, bool) and extra > 0 else 0
                d["auth"][event] = d["auth"].get(event, 0) + 1 + min(extra, 10 ** 9)
                return
            for kind, key in (("client", client), ("cred", cred)):
                if not isinstance(key, str):
                    continue
                key = key[:64]
                if key not in d[kind] and len(d[kind]) >= NAMES_PER_DAY:
                    key = "(other)"         # bounded memory: made-up names cannot grow the map without limit
                m = d[kind].setdefault(key, {})
                m[cls] = m.get(cls, 0) + 1

    def _trim_locked(self):
        keep = sorted(self._days)[-(MAX_DAYS + 2):]
        for k in list(self._days):
            if k not in keep:
                del self._days[k]

    def backfill(self, path, before_seq):
        """Count the records with seq < before_seq from the last WINDOW_BYTES of the log, then mark available."""
        try:
            if path:
                if not os.path.exists(os.path.dirname(os.path.abspath(path))):
                    raise OSError("no audit directory")
                size = os.path.getsize(path) if os.path.exists(path) else 0
                with open(path, "rb") if size else open(os.devnull, "rb") as f:
                    if size > self.WINDOW_BYTES:
                        f.seek(size - self.WINDOW_BYTES)
                        f.readline()            # a partial line
                    for n, line in enumerate(f):
                        if n >= self.MAX_LINES:
                            break
                        try:
                            rec = json.loads(line)
                        except ValueError:
                            continue
                        seq = rec.get("seq") if isinstance(rec, dict) else None
                        if not isinstance(seq, int) or isinstance(seq, bool) or seq >= before_seq:
                            continue
                        ts = rec.get("ts")
                        if isinstance(ts, (int, float)) and not isinstance(ts, bool):
                            try:
                                self.feed(rec.get("event"), rec, ts)
                            except (ValueError, TypeError, OverflowError, OSError):
                                continue        # one odd record is skipped, not the whole scan
            self.available = bool(path)
        except OSError:
            self.available = False

    def snapshot(self, days, live_credentials):
        """Completed UTC days only (never today), newest `days` of them. `by_credential` keeps only names in
        `live_credentials` (the live catalog without internal secrets), read at this moment."""
        today = _day(self.clock())
        with self._lock:
            done = sorted(d for d in self._days if d < today)[-days:]
            by_client, by_cred, auth = [], [], []
            for d in done:
                rec = self._days[d]
                by_client += [{"day": d, "client": c, "classes": dict(v)} for c, v in sorted(rec["client"].items())]
                by_cred += [{"day": d, "credential": c, "classes": dict(v)} for c, v in sorted(rec["cred"].items())
                            if c in live_credentials]
                if rec["auth"]:
                    auth.append({"day": d, "client_auth_failed": rec["auth"].get("client_auth_failed", 0),
                                 "client_disabled_denied": rec["auth"].get("client_disabled_denied", 0)})
        return {"available": self.available, "through": done[-1] if done else None, "days": days,
                "by_client": by_client, "by_credential": by_cred, "auth": auth}


# -- the per-client limiter and the recent-reads ring --------------------------------------------------------
class Limiter:
    def __init__(self, limit=RATE_LIMIT, clock=clock_mod.mono):
        self.limit, self.window = limit
        self.clock = clock
        self._lock = threading.Lock()
        self._hits = {}             # client id -> deque of times

    def hit(self, cid):
        now = self.clock()
        with self._lock:
            q = self._hits.setdefault(cid, deque())
            while q and now - q[0] >= self.window:
                q.popleft()
            if len(q) >= self.limit:
                return False
            q.append(now)
            if len(self._hits) > 4096:
                for k in [k for k, v in self._hits.items() if not v or now - v[-1] >= self.window]:
                    del self._hits[k]
            return True
