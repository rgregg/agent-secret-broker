"""HTTP sessions: a time-boxed standing permission for one credential, specific hosts and methods.

An agent that must make several related calls (log in, reuse the session cookie, carry a CSRF
token, log out) opens a session (`asb session open`, request mode `session`). A human approves it
once on a card that shows the credential, hosts, methods, time limit and call cap. The agent gets
a session id, not a secret. `asb http NAME METHOD URL --session ID` then goes through the broker
as usual but is released WITHOUT a new prompt and without a model verdict, as long as the call is
inside the session's scope. The broker keeps a per-session cookie jar and captured values in
memory; neither ever reaches the agent.

Invariants (enforced in broker.py and here, tested in tests/test_sessions.py):
  * a session is opened by a human: the open request is HIGH by code (no model call),
    never auto-approved by policy allow, Always, timed grants or SSH rules; a human decides it on
    the approval site, a notification button (push, Home Assistant, Telegram) or the approver app,
    and only the approval site can shorten its limits. The one other
    way in is an explicit `http_session` / `ws_session` rule (sessionrules.py) that bounds the
    whole manifest and caps the limits; an Always on the session card (approval site or app, never a
    notification) stores such a rule bounded by exactly that card (`_session_always_create`);
  * absolute expiry: the deadline is fixed at approval time (default 15 minutes, hard maximum
    configurable). No sliding extension, no renewal, no idle refresh: use never moves it. At the
    deadline the session is abandoned: jar and captured values are dropped, it is marked expired,
    every further call fails with a dedicated error, `session_expired` is audited. A sweeper does
    this even when nobody calls;
  * bound to the authenticated client: another client (or the legacy shared key, when the session
    belongs to an enrolled client) gets exactly the answer an unknown id gets. Ids are 192 bits of
    randomness, looked up by their hash and compared in constant time;
  * a session can only narrow its credential: hosts inside `allowed_hosts`, http credentials only,
    methods declared up front (GET and HEAD by default), a call cap. Anything out of scope is
    REFUSED, never prompted: the agent opens a new session if it needs more;
  * jar and captured values live in memory only, are masked wherever an upstream echoes them,
    and appear in no audit record, history row, request detail, log, notification, page or result;
  * no exception text reaches an agent, a log, the audit log, history or a page: only class names
    and coarse categories.
"""
import hashlib
import hmac
import html
import http.client
import json
import math
import re
import secrets
import socket
import ssl
import threading
import time
import unicodedata
import urllib.error
import urllib.parse
import urllib.request
from collections import OrderedDict
from email.utils import parsedate_to_datetime

from .backends import BackendError
from . import destguard
from . import placeholders as placeholders_mod
from . import httpcheck
from . import masking
from . import clients as clients_mod
from . import credlinks
from . import clock as clock_mod
from . import credreq as credreq_mod
from . import guidance as guidance_mod
from . import sessionrules

DEFAULTS = {"enabled": True, "default_ttl_s": 900, "max_ttl_s": 3600, "max_calls": 200, "max_per_client": 3}
TTL_FLOOR = 30                  # seconds: the shortest session
TTL_CEIL = 86400                # the largest `max_ttl_s` the config may set
CALLS_CEIL = 10000              # the largest `max_calls` the config may set
DEFAULT_CALLS = 200             # what `asb session open` asks for when --max-calls is not given
METHODS_ALL = ("GET", "HEAD", "OPTIONS", "POST", "PUT", "PATCH", "DELETE")
DEFAULT_METHODS = ("GET", "HEAD")
MAX_HOSTS = 5
MAX_TOTAL = 20                  # open sessions across all clients
MAX_PENDING_PER_CLIENT = 2      # session requests waiting for the human, per client
MAX_COOKIES = 50                # per jar
MAX_COOKIE_BYTES = 4096         # name + value
MAX_CAPTURES = 16               # captured values per session
MAX_CAPTURE_BYTES = 4096        # per captured value
MAX_CAPTURE_EXPRS = 8           # capture expressions per call
MAX_URL = 8192                  # per call: url, header values, header count, placeholders
MAX_HEADER_NAME, MAX_HEADERS, MAX_PLACEHOLDERS, MAX_PLACEHOLDER_NAME = 256, 50, 100, 64
MAX_CALL_BODY = 262_144          # 256 KB: bigger bodies use plain `asb http` (every body is scanned, so the size is bounded)
REFUSAL_LOG_PER_MIN = 5
REFUSAL_LOG_KEYS = 1000
CALL_TIMEOUT_S = 30
MASK_MIN = 4                    # captured, cookie and credential values shorter than this are not masked
MAX_HOST_LOG = 255
MAX_RETAINED_RESULTS = 4        # finished, uncollected session-call results kept per session (the rest are dropped)
MAX_TOMBSTONES = 500            # ended sessions remembered (id hash -> client, reason) so the owner is told why
TOMBSTONE_S = 86400
SWEEP_S = 5
READ_LIMIT = 1_000_000          # response bytes read (same ceiling as plain http)
SID_RE = re.compile(r"^[A-Za-z0-9_-]{32}\Z")
NAME_RE = re.compile(r"^[A-Za-z][A-Za-z0-9_]{0,31}\Z")
_HEADER_RE = re.compile(r"^[A-Za-z0-9-]{1,64}\Z")
_COOKIE_NAME_RE = re.compile(r"^[A-Za-z0-9_.-]{1,64}\Z")
_KEY_RE = re.compile(r"^[A-Za-z0-9_-]{1,64}\Z")
_TOKEN_RE = re.compile(r"^[!#$%&'*+.^_`|~0-9A-Za-z-]+\Z")
_JSON_UNESC = re.compile(r"\\u(?:\{([0-9a-fA-F]{1,6})\}|([0-9a-fA-F]{4}))")
_HEX_ESC = re.compile(r"\\x([0-9a-fA-F]{2})")
_QP_ESC = re.compile(r"=([0-9A-Fa-f]{2})")
_ENTITY = re.compile(r"&#([xX][0-9a-fA-F]{1,6}|[0-9]{1,7});?")
DECODE_ROUNDS = 5
MAX_FREE_REFUSALS = 10          # refusals that cost the caller nothing (it never left the broker), per session
ALLOWED_HEADERS = ("accept", "accept-language", "content-type", "user-agent", "if-none-match", "if-modified-since",
                   "authorization", "x-csrf-token", "x-updated-csrf-token", "x-requested-with", "x-api-key")
# (the catalog has no "declared auth header" metadata, so no credential adds names to this list)
CONTENT_TYPES = ("application/json", "application/x-www-form-urlencoded", "text/plain", "application/graphql",
                 "multipart/form-data")
_BOUNDARY_RE = re.compile(r"^boundary=\"?[A-Za-z0-9'()+_,./:=?-]{1,70}\"?\Z", re.I)
_CHARSET_RE = re.compile(r"^charset=\"?utf-8\"?\Z", re.I)
_PLACEHOLDER_VALUE = re.compile(r"^(Bearer |Basic |Token )?\{\{[A-Za-z0-9_.]{1,64}\}\}\Z")
_HOSTPORT_RE = re.compile(r"^([A-Za-z0-9](?:[A-Za-z0-9.-]{0,251}[A-Za-z0-9])?)(?::([0-9]{1,5}))?\Z")
_ILLEGAL_HEADER_VALUE = re.compile(r"[\x00-\x08\x0a-\x1f\x7f]")
_HEADER_TOKEN = re.compile(r"^[!#$%&'*+.^_`|~0-9A-Za-z-]+\Z")
_CTRL = re.compile(r"[\x00-\x1f\x7f]")
REASON = "an HTTP session always needs a human to approve it; always high"
WARNING = ("The requesting agent asked for this session. Its purpose text is the agent's own claim and "
           "is not verified. If you approve, this client may make the calls described here, using the "
           "stored credential, WITHOUT asking you again, until the time runs out or the call cap is used. "
           "Each call is logged but you are not asked about it. The time limit is fixed from the moment "
           "you approve: it is never extended or renewed.")


class SessionError(PermissionError):
    """A session call that is refused. `code` is the machine-readable class the client maps to an
    exit code; the text is fixed (never exception text, never the id or a value)."""

    def __init__(self, message, code, http=403):
        super().__init__(message)
        self.code, self.http = code, http


class SessionOpenError(Exception):
    """Opening failed at approval time; the message is curated and safe to show the agent."""


# ---------------------------------------------------------------- config
def _int(v):
    return isinstance(v, int) and not isinstance(v, bool)


def parse_config(raw, field="sessions"):
    """Validate `sessions` -> the full dict with defaults. None means the defaults. Raises
    ValueError naming the field."""
    if raw is None:
        raw = {}
    if not isinstance(raw, dict):
        raise ValueError(f"{field} must be an object")
    for k in raw:
        if k not in DEFAULTS:
            raise ValueError(f"{field}.{k} is not a known option")
    out = {**DEFAULTS, **raw}
    if not isinstance(out["enabled"], bool):
        raise ValueError(f"{field}.enabled must be true or false")
    if not _int(out["max_ttl_s"]) or not TTL_FLOOR <= out["max_ttl_s"] <= TTL_CEIL:
        raise ValueError(f"{field}.max_ttl_s must be a whole number of seconds from {TTL_FLOOR} to {TTL_CEIL}")
    if not _int(out["default_ttl_s"]) or not TTL_FLOOR <= out["default_ttl_s"] <= out["max_ttl_s"]:
        raise ValueError(f"{field}.default_ttl_s must be a whole number of seconds from {TTL_FLOOR} "
                         f"up to {field}.max_ttl_s")
    if not _int(out["max_calls"]) or not 1 <= out["max_calls"] <= CALLS_CEIL:
        raise ValueError(f"{field}.max_calls must be a whole number from 1 to {CALLS_CEIL}")
    if not _int(out["max_per_client"]) or not 1 <= out["max_per_client"] <= 20:
        raise ValueError(f"{field}.max_per_client must be a whole number from 1 to 20")
    return out


# ---------------------------------------------------------------- capture expressions
def parse_jsonpath(text):
    """`$.a.b[0].c` -> ["a", "b", 0, "c"]. Dotted keys and array indexes only; anything else
    (wildcards, filters, recursion, quoted keys, slices) is a ValueError: fail closed."""
    if not isinstance(text, str) or not text.startswith("$") or len(text) > 200:
        raise ValueError("bad capture json path")
    segs, i, n = [], 1, len(text)
    while i < n:
        if text[i] == ".":
            j = i + 1
            while j < n and text[j] not in ".[":
                j += 1
            key = text[i + 1:j]
            if not _KEY_RE.match(key):
                raise ValueError("bad capture json path")
            segs.append(key)
            i = j
        elif text[i] == "[":
            j = text.find("]", i)
            idx = text[i + 1:j] if j > 0 else ""
            if not (idx.isascii() and idx.isdigit() and len(idx) <= 4):
                raise ValueError("bad capture json path")
            segs.append(int(idx))
            i = j + 1
        else:
            raise ValueError("bad capture json path")
    if not segs or len(segs) > 12:
        raise ValueError("bad capture json path")
    return segs


def parse_capture(text):
    """`NAME=header:X-CSRF-Token | cookie:NAME | json:$.a.b` -> (name, kind, arg). ValueError on
    anything else; the message is fixed text and never repeats the input."""
    if not isinstance(text, str) or len(text) > 300 or "=" not in text:
        raise ValueError("bad capture expression: use NAME=header:X | cookie:NAME | json:$.a.b")
    name, _, expr = text.partition("=")
    kind, _, arg = expr.partition(":")
    if not NAME_RE.match(name):
        raise ValueError("bad capture name: a letter, then letters, digits or _ (up to 32)")
    if kind == "header" and _HEADER_RE.match(arg):
        if arg.lower() in ("set-cookie", "set-cookie2"):
            raise ValueError("bad capture expression: use cookie:NAME to capture a cookie")
        return name, "header", arg.lower()
    if kind == "cookie" and _COOKIE_NAME_RE.match(arg):
        return name, "cookie", arg
    if kind == "json":
        return name, "json", parse_jsonpath(arg)
    raise ValueError("bad capture expression: use NAME=header:X | cookie:NAME | json:$.a.b")


def json_value(obj, segs):
    """The string form of a scalar at `segs`, or None (missing, wrong type, an object or array)."""
    for s in segs:
        if isinstance(s, int):
            if not isinstance(obj, list) or s >= len(obj):
                return None
            obj = obj[s]
        else:
            if not isinstance(obj, dict) or s not in obj:
                return None
            obj = obj[s]
    if isinstance(obj, bool):
        return "true" if obj else "false"
    if isinstance(obj, (int, float)):
        return json.dumps(obj)
    return obj if isinstance(obj, str) else None


def storable(value):
    """A captured value is stored only if it is short printable ASCII text: it will be placed into URLs,
    headers and bodies later, so a control character or a non-ASCII one is refused at capture time."""
    return (isinstance(value, str) and 0 < len(value) <= MAX_CAPTURE_BYTES
            and all(" " <= ch <= "~" for ch in value))


# ---------------------------------------------------------------- cookie jar
class Jar:
    """A minimal, host-scoped cookie jar. Every cookie belongs to the exact host that set it (a
    Domain attribute widens nothing), is sent only to that host, honours Path, Secure, Max-Age and
    Expires, and is bounded in number and size. Memory only."""

    def __init__(self, clock, wall=clock_mod.now):
        self._clock = clock             # monotonic seconds: every expiry here is relative to it
        self._wall = wall               # only to turn an absolute Expires date into "seconds from now"
        self._c = OrderedDict()         # (host, path, name) -> {"value", "secure", "exp"}

    def store(self, host, req_path, https, set_cookies):
        now = self._clock()
        for raw in set_cookies:
            parsed = self._parse(raw)
            if parsed is None:
                continue
            name, value, attrs = parsed
            path = attrs.get("path", "")
            if not path.startswith("/"):
                path = req_path.rsplit("/", 1)[0] or "/"
            if "secure" in attrs and not https:
                continue                    # a secure cookie from a plain-http response is ignored
            exp = None
            if "max-age" in attrs:
                try:
                    age = int(attrs["max-age"])
                except ValueError:
                    age = None
                if age is not None:
                    if age <= 0:
                        self._c.pop((host, path, name), None)
                        continue
                    exp = now + age
            elif "expires" in attrs:
                try:
                    when = parsedate_to_datetime(attrs["expires"]).timestamp() - self._wall()
                except (TypeError, ValueError, IndexError, OverflowError):
                    when = None
                if when is not None:
                    if when <= 0:
                        self._c.pop((host, path, name), None)
                        continue
                    exp = now + when
            key = (host, path, name)
            if key not in self._c and len(self._c) >= MAX_COOKIES:
                continue
            self._c[key] = {"value": value, "secure": "secure" in attrs, "exp": exp}

    @staticmethod
    def _parse(raw):
        if not isinstance(raw, str) or len(raw) > 8192 or _CTRL.search(raw):
            return None
        parts = [p.strip() for p in raw.split(";")]
        name, eq, value = parts[0].partition("=")
        name = name.strip()
        if not eq or not _TOKEN_RE.match(name) or len(name) + len(value) > MAX_COOKIE_BYTES:
            return None
        attrs = {}
        for p in parts[1:]:
            k, _, v = p.partition("=")
            k = k.strip().lower()
            if k in ("path", "max-age", "expires", "secure", "domain", "samesite", "httponly") and k not in attrs:
                attrs[k] = v.strip()
        return name, value.strip(), attrs

    def header(self, host, path, https):
        """The Cookie header value for a request, or None."""
        now = self._clock()
        out = []
        for key in list(self._c):
            h, cpath, name = key
            c = self._c[key]
            if c["exp"] is not None and c["exp"] <= now:
                del self._c[key]
                continue
            if h != host or (c["secure"] and not https):
                continue
            if not (path == cpath or (path.startswith(cpath) and (cpath.endswith("/") or path[len(cpath)] == "/"))):
                continue
            out.append((-len(cpath), name, c["value"]))
        out.sort(key=lambda t: t[0])
        return "; ".join(f"{n}={v}" for _, n, v in out) or None

    def get(self, host, name, https=True):
        """(value, secure) of the best-matching live cookie, or (None, False). A Secure cookie is not returned
        for an http call."""
        now = self._clock()
        best = None
        for (h, cpath, n), c in self._c.items():
            if h == host and n == name and (c["exp"] is None or c["exp"] > now) and (https or not c["secure"]):
                if best is None or len(cpath) > len(best[0]):
                    best = (cpath, c["value"], c["secure"])
        return (best[1], best[2]) if best else (None, False)

    def values(self):
        return [c["value"] for c in self._c.values()]

    def __len__(self):
        return len(self._c)

    def clear(self):
        self._c.clear()


ENDED = {"unknown": ("unknown session", "session_unknown", 404),
         "expired": ("session expired: it reached its time limit and cannot be extended; open a new "
                     "one if the human agrees", "session_expired", 410),
         "ended": ("session ended: too many refused calls; open a new one if the human agrees",
                   "session_expired", 410),
         "closed": ("session closed; open a new one if the human agrees", "session_expired", 410),
         "revoked": ("session revoked by the human; do not reopen it without asking",
                     "session_expired", 410)}


def parse_host_entry(text):
    """`host` or `host:port` -> (host, port or None). A bare host means the default port of whichever
    scheme a call uses (80 for http, 443 for https); `host:port` means exactly that port. ValueError
    (fixed text) on anything else."""
    m = _HOSTPORT_RE.match(text) if isinstance(text, str) else None
    if not m or (m.group(2) is not None and not 1 <= int(m.group(2)) <= 65535):
        raise ValueError(f"hosts must be 1 to {MAX_HOSTS} plain host names, each optionally with :port (--host)")
    return m.group(1).lower(), (int(m.group(2)) if m.group(2) else None)


def host_label(entry):
    """How a manifest host is shown to the human: a bare host says which ports it means."""
    return entry if ":" in entry else f"{entry} (ports 80 and 443)"


class Session:
    """One approved session. Everything secret about it (jar, captures) stays in this object. Time is
    monotonic: `opened` and `expires` are readings of the session clock, never wall time (wall time is
    kept only for display and the audit log)."""

    kind = "http"

    def __init__(self, sid, pid, client, cred, hosts, methods, ttl_s, max_calls, opened, purpose, approver,
                 clock):
        self.id, self.pid = sid, pid
        self.cid, self.cname = client["id"], client["name"]
        self.cred, self.hosts, self.methods = cred, tuple(hosts), tuple(methods)
        self.scopes = tuple(parse_host_entry(h) for h in hosts)
        self.ttl_s, self.max_calls = ttl_s, max_calls
        self.opened, self.expires = opened, opened + ttl_s       # absolute: never moved
        self.calls = 0
        self.purpose, self.approver = purpose, approver
        self.jar = Jar(clock)
        self.captures = {}
        self.https_only = set()         # captures taken from an https response: only ever substituted into an https call
        self.lock = threading.Lock()
        self.dead = False
        self.end_reason = None
        self.free_refusals = 0          # refusals after the vault read that cost the caller nothing
        self.stop_requested = False     # a human revoke or owner close after it ended (a running download stops)

    def in_scope(self, scheme, host, port):
        """Host and port allowed by the manifest. `port` is the effective port of the call."""
        default = 443 if scheme == "https" else 80
        return any(h == host and (p == port if p is not None else port == default) for h, p in self.scopes)

    def drop(self, reason="expired"):
        """Abandon: forget every secret this session holds."""
        with self.lock:
            self.dead = True
            self.end_reason = reason
            self.jar.clear()
            self.captures.clear()
            self.https_only.clear()


# ---------------------------------------------------------------- performing a call
def coarse_class(exc):
    """A coarse category for a failed upstream call. Never the exception's text."""
    if isinstance(exc, urllib.error.URLError) and not isinstance(exc, urllib.error.HTTPError):
        exc = exc.reason if isinstance(exc.reason, BaseException) else exc
    if isinstance(exc, (socket.timeout, TimeoutError)):
        return "timeout"
    if isinstance(exc, ssl.SSLError):
        return "tls"
    if isinstance(exc, socket.gaierror):
        return "dns"
    if isinstance(exc, ConnectionError):
        return "connection"
    if isinstance(exc, destguard.DestinationRefused):
        return "destination not allowed"
    if isinstance(exc, (ValueError, http.client.InvalidURL)):
        return "invalid request"
    if isinstance(exc, (OSError, http.client.HTTPException)):
        return "connection"
    return "other"


def placeholders(text):
    """The {{NAME}} names in `text` (see placeholders.py for what counts; everything else is literal text).
    A name longer than MAX_PLACEHOLDER_NAME is returned as a marker that no credential or capture can match.
    ValueError when there are more than MAX_PLACEHOLDERS."""
    out = []
    for piece in placeholders_mod.scan(text):
        if piece[0] == placeholders_mod.PH:
            name = piece[1]
            out.append(name if len(name) <= MAX_PLACEHOLDER_NAME else "\0toolong")
            if len(out) > MAX_PLACEHOLDERS:
                raise ValueError("too many placeholders")
    return out


def fill(text, values):
    """Substitute {{NAME}} in one pass (a substituted value is never scanned again, so an
    upstream-supplied value cannot smuggle in another placeholder). Linear. KeyError for an unknown name."""
    return "".join(piece[1] if piece[0] == placeholders_mod.LIT else values[piece[1]]
                   for piece in placeholders_mod.scan(text))


def mask_values(text, values):
    """Replace every value of MASK_MIN or more characters (longest first) with ***. Shorter values are
    not masked: that would corrupt ordinary words and numbers in a response."""
    return masking.mask_values(text, values)


def _origin(url):
    """(scheme, host, effective port, path) of a url, or ("", "", 0, "") when it cannot be read."""
    try:
        u = urllib.parse.urlsplit(url)
        port = u.port or (443 if u.scheme == "https" else 80)
        return u.scheme, (u.hostname or "").lower(), port, (u.path or "/") + (("?" + u.query) if u.query else "")
    except ValueError:
        return "", "", 0, ""


OVERRIDE_REFUSED = "a session call cannot use a method override (the text `method` is not allowed in it)"


def _join_surrogates(t):
    """Recombine UTF-16 surrogate pairs produced by separate \\uD83D\\uDC26 style escapes into one character."""
    if not any("\ud800" <= ch <= "\udfff" for ch in t):
        return t
    return t.encode("utf-16-le", "surrogatepass").decode("utf-16-le", "replace")


def _decode_step(t):
    """One round of every decoding an upstream might apply: percent, HTML numeric entities, \\uXXXX and \\xNN
    escapes, quoted-printable =XX, then NFKC normalisation."""
    t = urllib.parse.unquote_to_bytes(t.encode("utf-8", "replace")).decode("utf-8", "replace")
    t = _ENTITY.sub(lambda m: chr(min(int(m.group(1)[1:], 16) if m.group(1)[0] in "xX" else int(m.group(1)), 0x10FFFF)), t)
    t = _JSON_UNESC.sub(lambda m: chr(min(int(m.group(1) or m.group(2), 16), 0x10FFFF)), t)
    t = _HEX_ESC.sub(lambda m: chr(int(m.group(1), 16)), t)
    t = _QP_ESC.sub(lambda m: chr(int(m.group(1), 16)), t)
    t = _join_surrogates(t)
    return unicodedata.normalize("NFKC", t)


def _text_views(data):
    """Text views of `data` to scan: a str is itself; bytes are decoded as UTF-8 (errors replaced) AND as latin-1
    (so mojibake cannot hide text), and always as UTF-16 and UTF-32 in both byte orders."""
    if not isinstance(data, bytes):
        return [data]
    views = [data.decode("utf-8", "replace"), data.decode("latin-1")]
    try:                                    # text that was UTF-8 encoded twice
        views.append(data.decode("utf-8").encode("latin-1").decode("utf-8"))
    except (UnicodeError, ValueError):
        pass
    for enc in ("utf-16-le", "utf-16-be", "utf-32-le", "utf-32-be"):      # BOM-less too: modifier letters have no NUL
        views.append(data.decode(enc, "replace"))
    return views


def _decoded_forms(data):
    """Lowercased forms of `data` for the substring test: every text view, raw, then up to DECODE_ROUNDS rounds of
    every decoding (NFKC included), each also with backslashes removed, and each with every non-letter removed."""
    forms = set()
    for text in _text_views(data):
        cur = unicodedata.normalize("NFKC", text)
        forms.add(text)
        forms.add(cur)
        for _ in range(DECODE_ROUNDS):
            nxt = _decode_step(cur)
            if nxt == cur:                  # a fixed point: nothing more to decode
                break
            cur = nxt
            forms.add(cur)
    forms |= {f.replace("\\", "") for f in forms}
    out = set()
    for f in forms:
        f = f.casefold()
        out.add(f)
        out.add(re.sub(r"[^a-z]", "", f))
    return out


def _has_method_text(data):
    return any("method" in f for f in _decoded_forms(data))


HEADER_REFUSED = "a session call may use only a fixed set of plain headers (see `asb help session`)"


def _content_type_ok(value):
    parts = [p.strip() for p in value.split(";")]
    media, params = parts[0].lower(), parts[1:]
    if media not in CONTENT_TYPES or len(params) > 2 or len(value) > 200:
        return False
    boundary = charset = 0
    for prm in params:
        if _CHARSET_RE.match(prm):
            charset += 1
        elif media == "multipart/form-data" and _BOUNDARY_RE.match(prm):
            boundary += 1
        else:
            return False
    return charset <= 1 and boundary == (1 if media == "multipart/form-data" else 0)


def header_problem(headers):
    """A fixed reason unless every header is on the exact-name allowlist, else None. Fail closed: Content-Length,
    Connection, Expect, TE, Upgrade, Trailer, Transfer-Encoding, Content-Encoding, Host, Cookie, Proxy-*,
    Forwarded, X-Forwarded-*, X-Original-*, X-Rewrite-*, Accept-Encoding, duplicates and every other name are
    refused (urllib sets Content-Length itself, from the bytes it sends). Content-Type is one of CONTENT_TYPES
    with at most `charset=utf-8` (and, for multipart, a boundary). A value containing a placeholder must BE a
    placeholder, optionally after Bearer/Basic/Token. Checked on the template: it never depends on a secret."""
    seen = set()
    for k, v in headers.items():
        low = k.lower()
        if low in seen or low not in ALLOWED_HEADERS or httpcheck.forbidden(low):
            return HEADER_REFUSED
        seen.add(low)
        if low == "content-type":
            if not _content_type_ok(v):
                return HEADER_REFUSED
        elif "{{" in v and not _PLACEHOLDER_VALUE.match(v):
            return HEADER_REFUSED
    return None


def neutralize(text, values=None):
    """`text` with every {{NAME}} replaced by `values[NAME]` when given, else by the neutral token P. Linear.
    Used so that scans of the agent's own text never depend on a credential's secret content. Reads the text
    through the same scanner as fill(), so what a scan sees is what is sent."""
    return "".join(piece[1] if piece[0] == placeholders_mod.LIT else (values or {}).get(piece[1], "P")
                   for piece in placeholders_mod.scan(text))


def override_problem(methods, url, headers, body, binary=False):
    """A fixed reason when the call could smuggle in another HTTP verb, else None. ONE fail-closed rule, no
    parsers (every parser is a differential against the upstream's): the call is refused when its URL
    (path, parameters, query and fragment; userinfo is refused outright), any header NAME or VALUE, or its
    body contains the text `method` (case-insensitive) in any decoded form (see _decoded_forms). It also
    refuses legitimate fields such as `payment_method`: such calls use plain `asb http` without --session.
    A multipart body that declares a Content-Transfer-Encoding is refused. `methods` is unused (kept for the
    extension point). `body` is bytes or None. Applies to the template and again to what is sent."""
    try:
        parts = urllib.parse.urlsplit(url)
    except ValueError:
        return OVERRIDE_REFUSED
    if "@" in parts.netloc:
        return OVERRIDE_REFUSED
    tail = url.split(parts.netloc, 1)[1] if parts.netloc and parts.netloc in url else url
    if _has_method_text(tail):
        return OVERRIDE_REFUSED
    for k, v in headers.items():
        if _has_method_text(k) or _has_method_text(v):
            return OVERRIDE_REFUSED
    if body:
        ctype = next((v for k, v in headers.items() if k.lower() == "content-type"), "").lower()
        if isinstance(body, bytes) and not binary and not ctype.startswith("multipart/form-data"):
            try:
                body.decode("utf-8")
            except UnicodeDecodeError:
                return OVERRIDE_REFUSED         # text we cannot read as UTF-8 is text we cannot check
        if _has_method_text(body):
            return OVERRIDE_REFUSED
        if ctype.startswith("multipart/") and any("content-transfer-encoding" in f or "contenttransferencoding" in f
                                                  for f in _decoded_forms(body)):
            return OVERRIDE_REFUSED
    return None


class NotSent(SessionError):
    """Refused before anything left the broker: the call is not charged."""

    def __init__(self, message, code="session_refused", http=403):
        super().__init__(message, code, http)


def _alive(sess, clock):
    """Raise the fixed ended/expired error unless the session is alive now. Call with sess.lock held."""
    if sess.dead:
        raise SessionError(*ENDED[sess.end_reason if sess.end_reason in ENDED else "unknown"])
    if clock() >= sess.expires:
        raise SessionError(*ENDED["expired"])


def _read_bounded(resp, sess, clock, t0, limit=READ_LIMIT):
    """Read at most READ_LIMIT bytes, giving up (TimeoutError) when the session deadline or CALL_TIMEOUT_S passes, so a
    slow-drip upstream cannot hold a call past either. Best effort on the per-read socket timeout too."""
    read = getattr(resp, "read1", None) or resp.read
    chunks, n = [], 0
    while n < limit:
        left = min(CALL_TIMEOUT_S - (time.monotonic() - t0), sess.expires - clock())
        if left <= 0:
            raise TimeoutError("deadline")
        try:
            sock = resp.fp.raw._sock
            sock.settimeout(max(0.1, left))
        except AttributeError:
            pass
        chunk = read(min(65536, limit - n))
        if not chunk:
            break
        chunks.append(chunk)
        n += len(chunk)
    return b"".join(chunks)


def run_http(sess, spec, env, tls, allowed_now, opener_for, clock, state, secret_env_values=None):
    """Perform one session call. `spec` is the full call (the broker keeps no copy of the body after this),
    `env` the credential values, spec["capture_expr"] the parsed capture expressions, `clock` the session
    clock. Returns (out, info): out is {"status", "headers", "body"} with Set-Cookie removed and every
    credential, cookie and captured value masked (including the ones this response deletes, rotates or
    that the caps reject); info is {"captured": [names], "missing": [names]}. Redirects are never followed.
    `state["sent"]` becomes True as soon as the credential has been substituted: from then on the call is
    charged whatever happens, so no outcome that depends on a secret's content is free. The session is
    re-checked after the upstream answers: a response that arrives after a revoke, close or the deadline
    is discarded and the fixed error raised."""
    r, finish_headers = prepare_http(sess, spec, env, allowed_now, clock, state, secret_env_values)
    with sess.lock:
        _alive(sess, clock)
        timeout = min(CALL_TIMEOUT_S, max(0.1, sess.expires - clock()))
    t0 = time.monotonic()
    margin = finish_headers.margin + 4096       # read past the cut: mask, then cut
    try:
        with opener_for(tls).open(r, timeout=timeout) as resp:
            status, msg, body = resp.status, resp.headers, _read_bounded(resp, sess, clock, t0, READ_LIMIT + margin)
    except urllib.error.HTTPError as e:
        try:
            status, msg, body = e.code, e.headers, _read_bounded(e, sess, clock, t0, READ_LIMIT + margin)
        finally:
            e.close()
    masker, out_headers, info = finish_headers(msg, body)
    try:
        masking.check_encoding(msg.items())
        shaped = masking.response_body(masker, body, READ_LIMIT, READ_LIMIT + margin)
    except masking.RefusedBody as e:
        e.status = status           # for the operator audit; the caller refuses the call
        raise
    out = {"status": status, "headers": out_headers, **shaped}
    return out, info


class _FinishHeaders:
    """What `prepare_http` hands back for the response: called with the response headers (and the body, for a
    `json:` capture), it updates the session's jar and captures and returns (masker, masked headers, info).
    `margin` is the masker margin of the values known before the call (how far past a cut to read)."""

    def __init__(self, fn, margin):
        self._fn, self.margin = fn, margin

    def __call__(self, msg, body=None, recheck=True):
        return self._fn(msg, body, recheck)


def prepare_http(sess, spec, env, allowed_now, clock, state, secret_env_values=None):
    """Build one session call without sending it: (urllib.request.Request, finish_headers). Every check
    `run_http` makes before sending is made here, the jar's cookie is added, and `state["sent"]` is set as in
    `run_http`. `finish_headers(msg, body=None, recheck=True)` takes the response headers (an
    http.client.HTTPMessage): it reads the header and cookie captures, stores the response's cookies in the
    jar, and returns (masker, headers with Set-Cookie removed and every value masked, info) where info is
    {"captured", "missing", "_over_budget"}. A `json:` capture reads `body` (a download has none and refuses
    such a capture before this). With `recheck` the session must still be alive (not revoked, closed, ended or
    past its deadline) when the response headers arrive, for an in-memory call and a download alike (as a plan
    download re-checks its plan then); once a download's first body byte is sent only `download_stopped` ends it,
    and a deadline alone no longer does."""
    if secret_env_values is None:
        secret_env_values = list(env.values())
    with sess.lock:
        _alive(sess, clock)
        values = {**env, **{"session." + k: v for k, v in sess.captures.items()}}
        https_only = frozenset(sess.https_only)     # read under the same lock as the values: no check-use gap
        before = sess.jar.values() + list(sess.captures.values())
    method = spec["method"]
    try:
        if spec.get("body_b64") is not None:
            import base64
            data = base64.b64decode(spec["body_b64"])
        elif spec.get("body"):
            data = fill(spec["body"], values).encode("utf-8")
        else:
            data = None
        hvalues = {k: masking.strip_one_newline(v) for k, v in values.items()}   # a header / url never ends in one
        url = fill(spec["url"], hvalues)
        headers = {k: fill(v, hvalues) for k, v in spec["headers"].items()}
    except (KeyError, ValueError, UnicodeError):
        raise NotSent("a placeholder or value in this call cannot be used", "session_refused") from None
    # ONE rule: a capture taken from an https response is only ever substituted into an https call (its final url)
    if not url.lower().startswith("https://") and any(
            ph.startswith("session.") and ph[8:] in https_only
            for t in [spec["url"], spec.get("body") or ""] + list(spec["headers"].values()) for ph in placeholders(t)):
        raise NotSent("a placeholder or value in this call cannot be used", "session_refused")
    state["sent"] = True        # charged from here on, whatever the credential's content makes of the checks below
    # The header and method checks ran on what the AGENT wrote (scope_problem, placeholders neutral), once per call. Only
    # when the call substitutes captured values (which an upstream chose, so `me`+`thod` could join into a verb) is the
    # substituted text scanned again, with credential placeholders still neutral so no outcome depends on a secret.
    texts = [spec["url"], spec.get("body") or ""] + list(spec["headers"].values())
    if any(ph.startswith("session.") for t in texts for ph in placeholders(t)):
        cap_values = {k: v for k, v in values.items() if k.startswith("session.")}
        scan_data = data if spec.get("body_b64") is not None else (
            neutralize(spec["body"], cap_values).encode("utf-8") if spec.get("body") else None)
        problem = override_problem(
            sess.methods, neutralize(spec["url"], cap_values),
            {k: neutralize(v, cap_values) for k, v in spec["headers"].items()}, scan_data,
            binary=spec.get("body_b64") is not None)
        if problem:
            raise NotSent(problem)
    scheme, host, port, path = _origin(url)
    if scheme not in ("http", "https") or not sess.in_scope(scheme, host, port) or host not in destguard.host_parts(allowed_now):
        raise NotSent("that host or port is outside this session's scope")
    # Everything below depends on credential content: one generic error for every cause, charged like a sent call.
    httpcheck.check_url(url)        # (one rule for every path: no control character incl. TAB, no whitespace, ASCII)
    for k, v in headers.items():
        if not _HEADER_TOKEN.match(k) or _ILLEGAL_HEADER_VALUE.search(v) or not v.isascii():
            raise ValueError("bad request")
    https = scheme == "https"
    with sess.lock:
        cookie = sess.jar.header(host, path.split("?")[0], https)
    if cookie:
        have = next((k for k in headers if k.lower() == "cookie"), None)
        headers[have or "Cookie"] = (headers[have] + "; " + cookie) if have else cookie
    with sess.lock:
        _alive(sess, clock)
    r = urllib.request.Request(url, data=data, method=method, headers=headers)
    exprs = spec.get("capture_expr") or []

    def finish(msg, body, recheck):
        caps, missing = {}, []
        parsed = None
        found = {}
        for name, kind, arg in exprs:          # read what the response offers before touching the session
            if kind == "header":
                found[name] = msg.get(arg)
            elif kind == "json":
                if parsed is None:
                    try:
                        parsed = [json.loads(body.decode("utf-8"))] if body is not None else [None]
                    except (ValueError, UnicodeDecodeError, RecursionError):
                        parsed = [None]
                found[name] = json_value(parsed[0], arg)
        set_cookies = msg.get_all("Set-Cookie") or []
        seen_values = [v for raw in set_cookies for v in [(Jar._parse(raw) or (None, None, None))[1]] if v]
        seen_values += [v for v in found.values() if isinstance(v, str)]
        with sess.lock:
            if recheck:
                _alive(sess, clock)             # revoked, closed or past the deadline meanwhile: discard it all
            sess.jar.store(host, path.split("?")[0], https, set_cookies)
            for name, kind, arg in exprs:
                if kind == "cookie":
                    val, _ = sess.jar.get(host, arg, https)
                    if val:
                        seen_values.append(val)
                else:
                    val = found.get(name)
                if storable(val) and not _has_method_text(val):     # a value that would later trip the override rule is not kept
                    caps[name] = val
                else:
                    missing.append(name)
            for name, val in list(caps.items()):
                if name in sess.captures or len(sess.captures) < MAX_CAPTURES:
                    sess.captures[name] = val
                    (sess.https_only.add if https else sess.https_only.discard)(name)
                else:
                    del caps[name]
                    missing.append(name)
            # mask what was held BEFORE this response (a cookie it deletes or a token it rotates may be echoed), what it
            # set or offered (even if a cap or rule rejected it), and what is held now
            secret_values = (secret_env_values + before + seen_values + sess.jar.values()
                             + list(sess.captures.values()))
        masker = masking.get_masker(secret_values)
        out_headers = {}
        for k, v in msg.items():
            if k.lower() in ("set-cookie", "set-cookie2"):
                continue
            out_headers[k] = masker.mask(v)
        return masker, out_headers, {"captured": sorted(caps), "missing": sorted(set(missing)),
                                     "_over_budget": masker.over_budget}

    return r, _FinishHeaders(finish, masking.get_masker(secret_env_values + before).margin)


def scope_problem(s, sc, names, method, spec, capture_names=(), allowed=destguard.entry_allows):
    """None when a call is inside the session's scope, else (reason_class, fixed message). `sc` is the
    credential's current catalog entry (None if it vanished), `capture_names` the names captured so far.
    Pure and linear in the size of the call: it reads only fields that never change after the session
    opens, and the caller runs it WITHOUT holding the store lock. The call cap is checked where the call
    is charged. (Extension point: a manifest rule check belongs here.)"""
    scheme, host, port, _ = _origin(spec["url"])
    try:
        has_ph_authority = "{{" in urllib.parse.urlsplit(spec["url"]).netloc
    except ValueError:
        has_ph_authority = True
    if has_ph_authority:                    # a value must never choose the host, port or userinfo
        return "url", "the url contains characters a session call cannot send"
    if list(names) != [s.cred]:
        return "credential", "the call names a different credential than the session's"
    if (sc is None or sc.get("ssh") or host not in destguard.host_parts(sc.get("allowed_hosts"))
            or not allowed(sc.get("allowed_hosts"), host, port)):
        return "host", "that host is not allowed for this session's credential"
    if scheme not in ("http", "https") or not s.in_scope(scheme, host, port):
        return "host", "that host or port is outside this session's scope; open a new session for it"
    if method not in s.methods:
        return "method", (f"{method} is not one of this session's methods ({', '.join(s.methods)}); "
                          "open a new session that declares it")
    if method in ("GET", "HEAD") and (spec.get("body") or spec.get("body_b64")):
        return "body", f"a {method} call cannot carry a body"
    why = header_problem(spec["headers"])
    if why:
        return "header", why
    # characters and length are checked on what the agent wrote (placeholders neutral), so these refusals never depend
    # on a secret; credential content is only checked after substitution, with one generic error, and charged
    nurl = neutralize(spec["url"])
    if len(nurl) > MAX_URL or not httpcheck.url_ok(nurl):
        return "url", "the url contains characters a session call cannot send"
    for k, v in spec["headers"].items():
        nv = neutralize(v)
        if not _HEADER_TOKEN.match(k) or _ILLEGAL_HEADER_VALUE.search(nv) or not nv.isascii():
            return "header", "a header contains characters a session call cannot send"
    body = spec.get("body")
    if spec.get("body_b64") is not None:
        import base64
        body = base64.b64decode(spec["body_b64"])
    elif isinstance(body, str):
        body = neutralize(body).encode("utf-8", "replace")
    why = override_problem(s.methods, neutralize(spec["url"]), {k: neutralize(v) for k, v in spec["headers"].items()},
                           body, binary=spec.get("body_b64") is not None)
    if why:
        return "method", why
    names_in = set(capture_names)
    texts = [spec["url"], spec.get("body") or ""] + list(spec["headers"].values())
    try:
        found = [ph for text in texts for ph in placeholders(text)]
    except ValueError:
        found = [None] * (MAX_PLACEHOLDERS + 1)
    if len(found) > MAX_PLACEHOLDERS:        # per call, not per string
        return "placeholder", f"a session call may use at most {MAX_PLACEHOLDERS} placeholders"
    for ph in found:
        if ph.startswith("session."):
            if ph[8:] not in names_in:
                return "missing_value", "a {{session.NAME}} value used here has not been captured in this session"
        elif ph not in sc["vars"]:
            return "placeholder", "a placeholder is not provided by the session's credential"
    return None


# ---------------------------------------------------------------- agent-side checks
def validate_open(cfg, spec, allowed_hosts, allowed=destguard.entry_allows, refused=lambda h: False):
    """The agent's open request -> the normalized spec, or ValueError/PermissionError with fixed
    text. `allowed_hosts` is the credential's list. Never repeats the agent's input."""
    purpose = credreq_mod.validate_purpose(spec.get("purpose"))
    hosts = spec.get("hosts")
    if not isinstance(hosts, list) or not 1 <= len(hosts) <= MAX_HOSTS:
        raise ValueError(f"hosts must be 1 to {MAX_HOSTS} plain host names, each optionally with :port (--host)")
    parsed = [parse_host_entry(h) for h in hosts]
    hosts = sorted({h if p is None else f"{h}:{p}" for h, p in parsed})
    def ok(h, p):       # a bare manifest host means ports 80 and 443; host:port means exactly that port
        return allowed(allowed_hosts, h, p) if p is not None else (allowed(allowed_hosts, h, 80) or allowed(allowed_hosts, h, 443))
    if any(h not in destguard.host_parts(allowed_hosts) or not ok(h, p) or refused(h) for h, p in parsed):
        raise PermissionError("a session host is outside this credential's allowed hosts: a session can "
                              "only narrow what the credential allows (see `asb list`)")
    methods = spec.get("methods")
    if methods is None:
        methods = list(DEFAULT_METHODS)
    if (not isinstance(methods, list) or not 1 <= len(methods) <= len(METHODS_ALL)
            or not all(isinstance(m, str) and m.upper() in METHODS_ALL for m in methods)):
        raise ValueError("methods must be some of " + ", ".join(METHODS_ALL))
    methods = [m for m in METHODS_ALL if m in {x.upper() for x in methods}]
    ttl = spec.get("ttl_s", cfg["default_ttl_s"])
    if not _int(ttl) or ttl < TTL_FLOOR:
        raise ValueError(f"the time limit must be at least {TTL_FLOOR} seconds")
    if ttl > cfg["max_ttl_s"]:
        raise ValueError(f"the time limit is above this broker's maximum of {cfg['max_ttl_s'] // 60} minutes")
    calls = spec.get("max_calls", min(DEFAULT_CALLS, cfg["max_calls"]))
    if not _int(calls) or calls < 1:
        raise ValueError("max calls must be a whole number of at least 1")
    if calls > cfg["max_calls"]:
        raise ValueError(f"max calls is above this broker's maximum of {cfg['max_calls']}")
    return {"purpose": purpose, "hosts": hosts, "methods": methods, "ttl_s": ttl, "max_calls": calls}


def parse_limits(get):
    """The approver's optional limits from the decision form: `get(name)` -> str or ''. Returns
    None when nothing was set, else {"ttl_s": int|None, "max_calls": int|None}, or {"bad": True}."""
    out, any_ = {"ttl_s": None, "max_calls": None}, False
    t, c = (get("session_ttl_min") or "").strip(), (get("session_max_calls") or "").strip()
    if t:
        any_ = True
        try:
            x = float(t) if len(t) <= 10 else float("nan")
            out["ttl_s"] = int(round(x * 60)) if math.isfinite(x) and x > 0 else None
        except ValueError:
            pass
        if out["ttl_s"] is None:
            return {"bad": True}
    if c:
        any_ = True
        if not (c.isascii() and c.isdigit() and len(c) <= 6):
            return {"bad": True}
        out["max_calls"] = int(c)
    return out if any_ else None


def check_limits(limits, spec):
    """The final (ttl_s, max_calls) for an approval, or None when the limits would lengthen the
    request or fall outside the allowed range. The approver may shorten, never lengthen."""
    ttl, calls = spec["ttl_s"], spec["max_calls"]
    if limits:
        if limits.get("bad"):
            return None
        t, c = limits.get("ttl_s"), limits.get("max_calls")
        if t is not None:
            if not TTL_FLOOR <= t <= ttl:
                return None
            ttl = t
        if c is not None:
            if not 1 <= c <= calls:
                return None
            calls = c
    return ttl, calls


# ---------------------------------------------------------------- html
CSS = """
.ses .meta{color:var(--muted);font-size:.8rem}
.sesbox{border:1px solid var(--warn);border-radius:.6rem;padding:.4rem .8rem;margin:.5rem 0}
.sesbox label{display:inline-flex;align-items:center;gap:.4rem;font-weight:600;font-size:.85rem;margin:.3rem .8rem .3rem 0}
.sesbox input[type=number]{font:inherit;width:6.5rem;min-height:2.25rem;padding:.2rem .5rem;border-radius:.5rem;
border:1px solid var(--line);background:var(--card);color:var(--fg)}
"""


def _fmt_ttl(s):
    if s % 3600 == 0:
        return f"{s // 3600} hr"
    if s % 60 == 0:
        return f"{s // 60} min"
    return f"{s} s"


def describe_html(req):
    """(what_html, note_html) for the card header. The purpose is shown escaped and marked as the
    agent's claim; every other value is validated text, escaped anyway."""
    sp, e = req.spec, html.escape
    na = guidance_mod.non_ascii_count(sp["purpose"])
    flag = (f" <span class='pill warn'>Non-ASCII characters: {na} (shown as U+XXXX)</span>" if na else "")
    extra = [m for m in sp["methods"] if m not in DEFAULT_METHODS]
    meth = ", ".join(sp["methods"])
    if extra:
        meth += (f" <span class='pill warn'>changes things: {e(', '.join(extra))}</span>")
    what = (f"<b>HTTP session</b> with credential <b>{credlinks.link(req.names[0])}</b><br>"
            f"Purpose, as the agent put it (unverified):<div class=crpurpose>{credreq_mod._esc(sp['purpose'])}</div>{flag}"
            f"Hosts and ports: {e('; '.join(host_label(h) for h in sp['hosts']))}<br>Methods: {meth}<br>"
            f"Time limit: {e(_fmt_ttl(sp['ttl_s']))} from the moment you approve (fixed, never extended)<br>"
            f"Call cap: {sp['max_calls']} calls<br>"
            "Redirects are never followed. Credential, cookie and captured values of 8 or more bytes are "
            "masked if the upstream echoes them; shorter ones are not.")
    return what, WARNING


def always_html(broker, req):
    """The Always chip of a session card (HTTP or WebSocket) with the exact scope of the rule it stores, or a line
    saying why it is not offered. Its confirm button sits in the card's form, so shortened limits apply."""
    e = html.escape
    ok, why = broker.session_always_eligibility(req)
    if not ok:
        return f"<p class=scope><small class=muted>Always not offered: {e(why)}.</small></p>"
    who = e(req.client["name"])
    scope = e(broker.session_always_scope(req))
    where = credlinks.link(req.names[0], tab="policies", text="the credential's Policies page")
    tip = (f"Approve this session, and open later {scope} for {who} without asking, up to the limits above. "
           "Revoke it on the credential's Policies page.")
    return ("<div class=auto><div class=chips>"
            f"<details class=alw><summary class='chip always' data-tip='{tip}' aria-label='Always: {tip}'>Always"
            f"</summary><div class=confirm><span>Approve this session, and open later <b>{scope}</b> for "
            f"<b>{who}</b> without asking, up to the limits above? A session asking for more asks again. "
            f"Revoke it on {where}.</span>"
            "<button class='btn sm approve' name=decision value=approve_always>Confirm</button>"
            "<span class=muted>Click Always again to cancel.</span></div></details></div></div>")


def actions_html(broker, req):
    """The decision controls: shorten the limits if you want, then Approve, Always (a session rule bounded by this
    card) or Deny. A notification or app Approve opens the session with the requested limits."""
    sp = req.spec
    return (
        "<div class=sesbox><small class=muted>You may shorten these; you cannot lengthen them.</small><br>"
        f"<label>Minutes <input type=number name=session_ttl_min step=any min=0.5 "
        f"max='{sp['ttl_s'] / 60:g}' value='{sp['ttl_s'] / 60:g}'></label>"
        f"<label>Max calls <input type=number name=session_max_calls step=1 min=1 "
        f"max='{sp['max_calls']}' value='{sp['max_calls']}'></label></div>"
        "<div class=decide-row><button class='btn approve' name=decision value=approve>Approve session</button>"
        "<button class='btn deny' name=decision value=deny>Deny</button></div>"
        + always_html(broker, req) +
        "<p class=scope><small class=muted>Needs you unless a session rule covers it: no timed grant or "
        "single-call Always does. A notification or app Approve opens it with the limits above. Revoke it any time "
        "on the Clients tab.</small></p>")


def sessions_section(broker, csrf, now=None):
    """'Active sessions' on the Clients tab: credential, client, hosts, methods, live time left,
    calls used, Revoke."""
    e = html.escape
    rows = broker.active_sessions()
    head = ("<h2 style='margin-top:1.6rem'>Active sessions</h2><p><small class=muted>A session lets one "
            "client make a limited set of calls without asking again. It ends at its deadline (never "
            "extended), when the agent closes it, or when you revoke it here; it is also dropped if the "
            "broker restarts.</small></p>")
    if not rows:
        return head + "<div class='card empty'>No active sessions</div>"
    body = []
    for r in rows:
        left = f"<time data-gexp='{int(r['expires_at'])}'>in {max(0, -(-r['left_s'] // 60))} min</time>"
        body.append(
            f"<tr><td data-label=Credential><b>{e(r['cred'])}</b>"
            f"<br><span class=idn>session {e(r['pid'])}</span></td>"
            f"<td data-label=Client>{e(r['client_name'])}<br><span class=idn>id {e(r['client_id'])}</span></td>"
            f"<td data-label=Hosts>{e('; '.join(host_label(h) for h in r['hosts']))}</td>"
            f"<td data-label=Methods>{e('WebSocket' if r.get('kind') == 'ws' else ', '.join(r['methods']))}</td>"
            f"<td data-label='Time left'>{left}</td>"
            f"<td data-label=Calls>{r['calls']} / {r['max_calls']}</td>"
            "<td><form method=post action='/sessions/revoke' class=inline>"
            f"<input type=hidden name=csrf value='{e(csrf)}'><input type=hidden name=pid value='{e(r['pid'])}'>"
            "<button class='btn deny'>Revoke</button></form></td></tr>")
    return (head + "<div class='cl ses'><table class=tbl><thead><tr><th>Credential</th><th>Client</th><th>Hosts</th>"
            "<th>Methods</th><th>Time left</th><th>Calls</th><th></th></tr></thead><tbody>"
            + "".join(body) + "</tbody></table></div>")


# ---------------------------------------------------------------- broker mixin
class SessionsMixin:
    """Methods mixed into Broker. Needs: cfg, log, audit, _lock, _by_id, _by_nonce, clients, _finish,
    _release helpers, _new_request, _retain_details."""

    def _init_sessions(self, config):
        self.sessions_cfg = parse_config(config.get("sessions"))
        self.sessions_clock = clock_mod.mono           # the shared monotonic clock (clock.py); tests may inject their own
        self._sess = {}                                # sha256(id) -> Session
        self._sess_tomb = OrderedDict()                # sha256(id) -> {"cid", "reason", "t"}
        self._sess_lock = threading.Lock()
        self._sess_downloads = {}                      # id(Session) -> (Session, count): sessions a relay is using
        self._refusal_log = OrderedDict()              # session pid (or "c:<client>") -> {"t", "n", "suppressed"}
        self._refusal_lock = threading.Lock()
        self._sweep_err_at = None
        threading.Thread(target=self._sessions_sweeper, daemon=True).start()

    def _sessions_sweeper(self):
        while True:
            time.sleep(SWEEP_S)
            self._sweeper_tick()

    def _sweeper_tick(self):
        """One sweep. A failure is logged by class name only (at most once a minute) and sweeping carries on."""
        try:
            if self._sess:      # while a session exists keep the catalog fresh, so a vault change reaches it (http and ws)
                self._sweep_refresh()
            self.sweep_sessions()
        except Exception as e:  # noqa: BLE001 -- never let the sweeper die; never log the text
            now = time.monotonic()
            if self._sweep_err_at is None or now - self._sweep_err_at >= 60:
                self._sweep_err_at = now
                try:
                    self.log("session_sweep_error", error_class=type(e).__name__)
                except Exception:  # noqa: BLE001
                    pass

    SWEEP_REFRESH_BACKOFF_S = 30.0

    def _sweep_refresh(self):
        """Refresh the catalog in a thread of its own so a slow vault never delays an expiry, idle or frame-deadline
        sweep. Nothing is started while the catalog is younger than its TTL (and nothing is armed: the next real
        refresh is not delayed). One refresh at a time; after a FAILED attempt the next one waits
        SWEEP_REFRESH_BACKOFF_S. When a refresh changes the catalog the sessions are re-checked at once."""
        th = getattr(self, "_sweep_refresh_thread", None)
        if (th is not None and th.is_alive()) or time.time() - self._catalog_at <= self.CATALOG_TTL:
            return
        if time.monotonic() < getattr(self, "_sweep_refresh_next", 0.0):
            return

        def run():
            before = self._catalog_at
            self._refresh_if(self.CATALOG_TTL, wait=False)
            if self._catalog_at == before and time.time() - before > self.CATALOG_TTL:
                self._sweep_refresh_next = time.monotonic() + self.SWEEP_REFRESH_BACKOFF_S    # it did not happen: back off
            else:
                self.sweep_sessions()               # the catalog changed under the sessions: check them now
        self._sweep_refresh_thread = threading.Thread(target=run, daemon=True, name="sessions-refresh")
        self._sweep_refresh_thread.start()

    @staticmethod
    def _skey(sid):
        return hashlib.sha256(sid.encode()).hexdigest()

    # -- state transitions (callers hold _sess_lock) ---------------------------------
    def _sess_end_locked(self, s, reason, now, actor=None, **extra):
        """Remove an active session, drop everything it holds, remember why, audit it. `reason` is
        expired | closed | revoked."""
        self._sess.pop(self._skey(s.id), None)
        used = s.calls
        s.drop(reason)
        self._sess_tomb[self._skey(s.id)] = {"cid": s.cid, "reason": reason, "t": now}
        while len(self._sess_tomb) > MAX_TOMBSTONES:
            self._sess_tomb.popitem(last=False)
        fields = {"session": s.pid, "client_id": s.cid, "client_name": s.cname, "calls": used,
                  "max_calls": s.max_calls, "unused": used == 0, "lifetime_s": max(0, int(now - s.opened)),
                  "names": [s.cred]}
        if actor is not None:
            fields["revoked_by"] = actor
        if getattr(s, "kind", "http") == "ws":
            self._ws_held_ended(s)              # a message still waiting for the human is settled: not sent
            fields.pop("unused", None)
            self.log("ws_session_closed", reason=reason, **fields, **self._ws_end_fields(s), **extra)
        elif reason == "ended":
            self.log("session_ended", reason="refusal_budget", **fields, **extra)
        else:
            self.log(f"session_{reason}", **fields, **extra)

    def _sess_lookup(self, sid, cid, now):
        """(Session or None, state) for `sid` as seen by client `cid`: ok | unknown | expired | closed |
        revoked. Another client's session, a malformed id and a made-up id are all `unknown`. An expired
        session is ended here (and audited) if the sweeper has not got to it yet. Caller holds _sess_lock."""
        if not isinstance(sid, str) or not SID_RE.match(sid):
            return None, "unknown"
        k = self._skey(sid)
        s = self._sess.get(k)
        if s is not None:
            if not hmac.compare_digest(s.id.encode(), sid.encode()) or s.cid != cid:
                return None, "unknown"
            if now >= s.expires:
                self._sess_end_locked(s, "expired", now)
                return None, "expired"
            return s, "ok"
        t = self._sess_tomb.get(k)
        if t is not None and t["cid"] == cid and now - t["t"] < TOMBSTONE_S:
            return None, t["reason"]
        return None, "unknown"

    def sweep_sessions(self):
        """End every session past its deadline (even when nobody calls) and forget old tombstones.
        Returns how many expired."""
        now = self.sessions_clock()
        n = 0
        with self._sess_lock:
            for s in list(self._sess.values()):
                if now >= s.expires:
                    self._sess_end_locked(s, "expired", now)
                    n += 1
                elif getattr(s, "kind", "http") == "ws":
                    if not self._ws_scope_ok(s):            # the catalog changed under an open session
                        self._sess_end_locked(s, "revoked", now, actor="scope_recheck")
                        n += 1
                        continue
                    r = s.sweep_reason(now)
                    if r:
                        self._sess_end_locked(s, r, now)
                        n += 1
            for k in [k for k, t in self._sess_tomb.items() if now - t["t"] >= TOMBSTONE_S]:
                del self._sess_tomb[k]
        return n

    def active_sessions(self):
        """Rows for the Clients tab, soonest-expiring first."""
        self.sweep_sessions()
        now = self.sessions_clock()
        with self._sess_lock:
            rows = [{"pid": s.pid, "cred": s.cred, "client_id": s.cid, "client_name": s.cname,
                     "hosts": list(s.hosts), "methods": list(s.methods),
                     "expires_at": clock_mod.now() + max(0, s.expires - now),      # wall time, for display only
                     "left_s": max(0, int(s.expires - now)), "calls": s.calls, "max_calls": s.max_calls,
                     "kind": getattr(s, "kind", "http")}
                    for s in self._sess.values()]
        return sorted(rows, key=lambda r: r["left_s"])

    def session_counts(self, cid, kind=None):
        """(this client's open sessions of `kind` (all kinds when None), all open sessions)."""
        self.sweep_sessions()               # an overdue session must not count against the caps
        with self._sess_lock:
            return (sum(s.cid == cid and (kind is None or getattr(s, "kind", "http") == kind)
                        for s in self._sess.values()), len(self._sess))

    # -- opening ---------------------------------------------------------------------
    def _validate_session(self, names, spec, client):
        """Validate an agent's open request and rewrite `spec` to what the card shows."""
        kind = spec.get("kind")
        if kind not in (None, "http", "ws"):
            raise ValueError("bad session kind")
        if kind == "ws":
            return self._validate_ws_session(names, spec, client)
        spec.pop("kind", None)
        if not self.sessions_cfg["enabled"]:
            raise PermissionError("http sessions are disabled")
        if len(names) != 1 or not isinstance(names[0], str):
            raise ValueError("a session uses exactly one credential")
        sc = self.cfg["secrets"].get(names[0])
        if sc is None or self._internal_hit(names):
            if not self._backend_ok:
                raise ValueError("unknown secret name, but the credential backend is not healthy "
                                 "(ask the operator to check `asb status`)")
            raise ValueError("unknown secret name")
        if sc.get("ssh"):
            raise PermissionError("an ssh key can only be used to sign (asb ssh-agent); a session is for "
                                  "http credentials")
        if not sc.get("allowed_hosts"):
            raise PermissionError("this credential has no allowed hosts, so it is not an http credential; "
                                  "a session works only with http credentials")
        out = validate_open(self.sessions_cfg, spec, self.allowed_entries(names[0]), self.dest_guard.port_ok,
                            self.dest_guard.host_refused)
        spec.clear()
        spec.update(out)

    def _session_pending(self, req):
        """Hand a validated open request to the human: high by code with no model call, notified
        without any action button, decided only on the approval site."""
        from . import risk as risk_mod
        a = risk_mod.assess("session", req.names, {}, None)
        if req.spec.get("kind") == "ws":
            a = {**a, "reasons": ["a WebSocket session always needs a human to approve it; always high"]}
        req.risk = {k: a[k] for k in ("level", "model", "reasons")}
        self.audit("assessed", req, model=None, reasons=a["reasons"], summary_source=None, summary_reason=None)
        sp = req.spec
        from . import wssessions as ws_mod
        self.audit("ws_session_requested" if sp.get("kind") == "ws" else "session_requested", req,
                   hosts=sp["hosts"], methods=sp["methods"], ttl_s=sp["ttl_s"], max_calls=sp["max_calls"],
                   **(ws_mod.target_audit(sp) if sp.get("kind") == "ws" else {}))
        if self._session_rule_claim(req):
            return req
        if not self.client_never_auto(req.client["id"]) and self._grant_claim(req):
            return req                  # a time-boxed grant (approval options 2 and 4)
        try:
            self._push(req)
        except Exception as e:  # noqa: BLE001 -- the card is on the page whatever the transport does
            self._fail_notify(req, e)
        return req

    def _session_rule_claim(self, req):
        """Approve a session open request from a matching `http_session` / `ws_session` rule (see sessionrules.py):
        a config rule, or one stored on the credential. Runs after every request-time refusal (the request is
        already validated against the credential's hosts, the destination guard and the internal key) and only for
        a client that may be auto-approved; the legacy key never matches. The session gets the LOWER of what it
        asked for and what the rule allows, set where a human's shortened limits go. Returns True when the request
        was finished here."""
        from . import autorules
        if self.client_never_auto(req.client["id"]):
            return False
        mode = "ws_session" if req.spec.get("kind") == "ws" else "http_session"
        stored = (self.cfg["secrets"].get(req.names[0]) or {}).get("auto_rules") or []
        now = time.time()
        rule = autorules.find(self.auto_rules + stored, mode, req.names, req.spec, req.client, now)
        limits = sessionrules.within(rule, mode, req.spec) if rule is not None else None
        if limits is None:
            return False
        with self._lock:                # a human decision and a rule never both act
            if req.status != "pending":
                return False
            req.status = "deciding"
            req.spec["final"] = limits
        if mode == "ws_session" and rule.get("allow_send") is not None:
            req.ws_pin = tuple(rule["allow_send"])  # the session's list can never grow past the rule's
        asked = (req.spec["ttl_s"], req.spec["max_calls"])
        fields = dict(rule_name=rule["name"], ttl_s=limits[0], max_calls=limits[1], shortened=limits != asked)
        if rule["source"] == "ui":
            self.audit("auto_rule_used", req, source="ui", rule_id=rule["id"], **fields)
            self.auto_rule_usage.record(req.names[0], rule["id"], now)
            who = dict(decision_source="ui_rule", rule_name=rule["name"])
        else:
            self.audit("auto_rule_used", req, source="config", **fields)
            who = dict(decision_source="config_rule", rule_name=rule["name"])
        self._release_and_finish(req, dict(via="policy", **who))
        return True

    # -- Always on a session card: a stored session rule bounded by exactly that card ----------------
    @staticmethod
    def session_always_fields(req, limits):
        """The `add_auto_rule` fields of the session rule an Always on `req`'s card stores, for `limits` =
        (ttl_s, max_calls): the manifest's hosts and methods (HTTP) or its scheme, host, port and path, with a
        query allowed only when the url has one (WebSocket). No name, no client: the creator adds them."""
        sp = req.spec
        ttl, calls = limits
        if sp.get("kind") == "ws":
            path, qmark, _ = str(sp.get("target") or "").partition("?")
            return {"mode": "ws_session", "host": sp.get("host"), "scheme": sp.get("scheme"), "port": sp.get("port"),
                    "path_prefix": path, "allow_query": bool(qmark), "max_ttl_s": ttl, "max_frames": calls}
        return {"mode": "http_session", "hosts": list(sp.get("hosts") or []), "methods": list(sp.get("methods") or []),
                "max_ttl_s": ttl, "max_calls": calls}

    def session_always_eligibility(self, req):
        """(ok, reason) for an Always on a session card. `reason` is shown to the approver when not ok. A session
        open request is high by code, so the usual Always ceiling does not apply: what this stores is a session
        rule, which bounds the window and ignores risk by design (sessionrules.py)."""
        if req.mode != "session":
            return False, "not a session request"
        if len(req.names) != 1:
            return False, "a session covers one credential"
        if self._internal_hit(req.names) is not None:
            return False, "this credential is internal"
        cid = req.client["id"]
        if not clients_mod.ID_RE.fullmatch(str(cid)) or not self.clients.is_active(cid):
            return False, "only an enrolled client can have a session rule (not the shared key)"
        if self.client_never_auto(cid):
            return False, "this client is set to never auto-approve"
        if "set_meta" not in self.backend.capabilities:
            return False, "the vault backend cannot record rules"
        from . import autorules
        sc = self.cfg["secrets"].get(req.names[0]) or {}
        if len(sc.get("auto_rules") or []) >= autorules.MAX_STORED:
            return False, f"this credential already has the maximum number of rules ({autorules.MAX_STORED})"
        f = self.session_always_fields(req, (req.spec.get("ttl_s"), req.spec.get("max_calls")))
        mode = f.pop("mode")
        try:
            rule = {**sessionrules.parse(mode, f, "rule"), "mode": mode}
        except ValueError:
            rule = None
        # The matcher's own test: a rule that would not match this very session could never open one.
        if rule is None or sessionrules.within(rule, mode, req.spec) is None:
            return False, "a rule cannot describe this session exactly (its path, query or hosts are not plain)"
        return True, ""

    def session_always_scope(self, req):
        """What the rule an Always on this card stores lets later sessions open, as plain text (validated fields)."""
        f = self.session_always_fields(req, (1, 1))
        if f["mode"] == "ws_session":
            path = (" (any path)" if f["path_prefix"] == "/" else f"{f['path_prefix']} and any path below it")
            q = ", with any query string" if f["allow_query"] else ", without a query string"
            return f"WebSocket sessions on {f['scheme']}://{f['host']}:{f['port']}{path}{q}"
        return f"HTTP sessions on {', '.join(host_label(h) for h in f['hosts'])} ({', '.join(f['methods'])})"

    def _session_always_name(self, req, existing):
        base = (f"Always: {req.names[0]} "
                + ("WebSocket session" if req.spec.get("kind") == "ws" else "session"))
        from . import autorules
        taken = {r["name"].lower() for r in existing}
        for n in range(1, 10):
            suffix = "" if n == 1 else f" ({n})"
            name = base[:autorules.MAX_NAME - len(suffix)] + suffix
            if name.lower() not in taken:
                return name
        return None

    def _session_always_create(self, req, actor, channel, who, rule_scope="client"):
        """Store the session rule a human asked for with Always on this session card. Never raises; sets
        req.always: applied | exists | not applied: <why>. The session itself is approved whatever happens here."""
        from . import autorules
        ok, why = self.session_always_eligibility(req)
        if not ok:
            req.always = f"not applied: {why}"
            self.audit("policy_change_refused", req, reason=why, **who)
            return
        name, final = req.names[0], tuple(req.spec["final"])
        mode = "ws_session" if req.spec.get("kind") == "ws" else "http_session"
        stored = (self.cfg["secrets"].get(name) or {}).get("auto_rules") or []
        probe = {**req.spec, "ttl_s": final[0], "max_calls": final[1]}
        rule = autorules.find(self.auto_rules + list(stored), mode, req.names, probe, req.client)
        if rule is not None and sessionrules.within(rule, mode, probe) == final:
            req.always, req.session_rule_name = "exists", rule["name"]
            return
        rname = self._session_always_name(req, stored)
        if rname is None:
            req.always = "not applied: this credential already has rules with that name"
            return
        fields = {**self.session_always_fields(req, final), "name": rname, "client": self._rule_client(req, rule_scope)}
        res = self.add_auto_rule(name, fields, "never", True, actor, peer=who.get("approver_peer"),
                                 client_ip=who.get("approver_ip"), channel=channel,
                                 req_client=req.client["id"])
        req.always = "applied" if res["status"] == "created" else f"not applied: {res['message'] or 'refused'}"
        if res["status"] == "created":
            req.session_rule_name = rname

    def _session_open(self, req, who):
        """The human approved: create the session. Returns the result handed to the agent once."""
        if req.spec.get("kind") == "ws":
            return self._ws_open(req, who)
        sp, cid, now = req.spec, req.client["id"], self.sessions_clock()
        ttl, calls = sp["final"]
        if not self.clients.is_active(cid):
            raise SessionOpenError("this client was revoked")
        sc = self.cfg["secrets"].get(req.names[0])
        if sc is None or sc.get("ssh") or not sc.get("allowed_hosts"):
            raise SessionOpenError("the credential is no longer available for http")
        if any(parse_host_entry(h)[0] not in destguard.host_parts(sc["allowed_hosts"])
               or self.dest_guard.host_refused(parse_host_entry(h)[0])
               or not (self.dest_guard.port_ok(self.allowed_entries(req.names[0]), parse_host_entry(h)[0],
                                               parse_host_entry(h)[1] or 80)
                       or (parse_host_entry(h)[1] is None
                           and self.dest_guard.port_ok(self.allowed_entries(req.names[0]), parse_host_entry(h)[0], 443)))
               for h in sp["hosts"]):
            raise SessionOpenError("a host is no longer allowed for this credential")
        self.sweep_sessions()
        with self._sess_lock:
            if not self.clients.is_active(cid):
                raise SessionOpenError("this client was revoked")
            if self._is_cred_busy([req.names[0]]):
                raise SessionOpenError("the credential is being modified; try again")
            mine = sum(s.cid == cid and getattr(s, "kind", "http") == "http" for s in self._sess.values())
            if mine >= self.sessions_cfg["max_per_client"] or len(self._sess) >= MAX_TOTAL:
                raise SessionOpenError("too many open sessions")
            sid = secrets.token_urlsafe(24)
            while any(s.pid == sid[:8] for s in self._sess.values()):
                sid = secrets.token_urlsafe(24)
            s = Session(sid, sid[:8], req.client, req.names[0], sp["hosts"], sp["methods"], ttl, calls, now,
                        sp["purpose"], who.get("approver"), lambda: self.sessions_clock())
            self._yolo_bound_session_locked(s, who)     # opened by YOLO mode: it ends with the window
            self._sess[self._skey(sid)] = s
        self.audit("session_opened", req, session=s.pid, hosts=sp["hosts"], methods=sp["methods"], ttl_s=ttl,
                   max_calls=calls, expires_at=int(clock_mod.now() + ttl), shortened=(ttl, calls) != (sp["ttl_s"], sp["max_calls"]))
        return {"session": {"id": sid, "expires_in": ttl, "hosts": sp["hosts"], "methods": sp["methods"],
                            "max_calls": calls}}

    # -- using -----------------------------------------------------------------------
    def _log_refusal(self, key, **fields):
        """Audit a refusal, coalesced: the first REFUSAL_LOG_PER_MIN per minute per session (or per client for an
        unknown id), then only a counter that rides on the next logged line (`suppressed`). The log cannot be flooded."""
        now = self.sessions_clock()
        event = fields.pop("_event", "session_refused")
        with self._refusal_lock:
            st = self._refusal_log.get(key)
            carry = 0
            if st is None or now - st["t"] >= 60:
                carry = st["suppressed"] if st else 0
                while len(self._refusal_log) >= REFUSAL_LOG_KEYS:
                    self._refusal_log.popitem(last=False)
                st = self._refusal_log[key] = {"t": now, "n": 0, "suppressed": 0}
            st["n"] += 1
            if st["n"] > REFUSAL_LOG_PER_MIN:
                st["suppressed"] += 1
                return
        if carry:
            fields["suppressed"] = carry
        self.log(event, **fields)

    def _meter_refusal(self, s):
        """A refusal that costs the caller nothing counts against the session's refusal budget; one more than
        MAX_FREE_REFUSALS ends the session."""
        if s is None:
            return
        with self._sess_lock:
            if s.dead:
                return
            s.free_refusals += 1
            if s.free_refusals > MAX_FREE_REFUSALS:
                self._sess_end_locked(s, "ended", self.sessions_clock())

    def _refuse(self, client, sess, reason, message, code="session_refused", http=403, **fields):
        """Audit (coalesced) and meter a refused call, then raise the fixed error."""
        if isinstance(fields.get("host"), str):
            fields["host"] = fields["host"][:MAX_HOST_LOG]
        self._log_refusal(sess.pid if sess else "c:" + client["id"], session=sess.pid if sess else None,
                          reason_class=reason, client_id=client["id"], client_name=client["name"], **fields)
        self._meter_refusal(sess)
        raise SessionError(message, code, http)

    _MISSING = ENDED

    def _session_call(self, names, spec, source, peer, client):
        """A `--session` http call: released with no prompt and no model verdict when it is inside
        the session's scope, refused (never prompted) otherwise. Returns the finished request.

        Locking: the store lock is held only for dictionary work (lookup, then charging the call);
        parsing, the scope check and the upstream call all run outside it, so no call, however hostile
        or slow, can delay another client's lookup, revoke, close or sweep."""
        client = client or dict(clients_mod.ClientStore.LEGACY_VIEW)
        cid = client["id"]
        if not self.sessions_cfg["enabled"]:
            raise PermissionError("http sessions are disabled")
        for k in ("method", "url", "headers"):
            if k not in spec:
                raise ValueError("bad request")
        hdrs = spec["headers"]
        if (not isinstance(hdrs, dict) or len(hdrs) > MAX_HEADERS or not all(
                isinstance(k, str) and isinstance(v, str) and len(k) <= MAX_HEADER_NAME and len(v) <= MAX_URL
                for k, v in hdrs.items())):
            raise ValueError("headers must be text, at most %d of them" % MAX_HEADERS)
        if (not isinstance(spec["url"], str) or len(spec["url"]) > MAX_URL or not isinstance(spec["method"], str)
                or len(spec["method"]) > 16):
            raise ValueError("url or method too long")
        body = spec.get("body")
        if body is not None and (not isinstance(body, str) or len(body) > MAX_CALL_BODY
                                  or len(body.encode("utf-8", "replace")) > MAX_CALL_BODY):
            raise ValueError("a session call body is limited to 256 KB; send larger bodies with plain asb http")
        if spec.get("body_b64") is not None and (not isinstance(spec["body_b64"], str)
                                                 or len(spec["body_b64"]) > MAX_CALL_BODY * 4 // 3 + 8):
            raise ValueError("a session call body is limited to 256 KB; send larger bodies with plain asb http")
        try:
            expr = [parse_capture(x) for x in (spec.get("capture") or [])]
        except TypeError:
            raise ValueError("bad capture expression") from None
        if len(expr) > MAX_CAPTURE_EXPRS or len({e[0] for e in expr}) != len(expr):
            raise ValueError("too many or repeated capture names")
        download = spec.get("download") is True
        if download and any(e[1] == "json" for e in expr):     # a streamed body is never parsed
            raise ValueError("a download cannot use a json: capture")
        if spec.get("body_b64") is not None:
            import base64
            import binascii
            try:
                raw_b64 = base64.b64decode(spec["body_b64"], validate=True)
            except (binascii.Error, ValueError):
                raise ValueError("body_b64 is not valid base64") from None
            if len(raw_b64) > MAX_CALL_BODY:
                raise ValueError("a session call body is limited to 256 KB; send larger bodies with plain asb http")
            if spec.get("body") is not None:
                raise ValueError("send body or body_b64, not both")
        sid = spec.get("session")
        method = spec["method"].upper()
        _, host, _, _ = _origin(spec["url"])
        shown = host[:MAX_HOST_LOG] or None
        active = self.clients.is_active(cid)    # a revoked client reaches nothing, even before its sessions are purged
        with self._sess_lock:
            s, state = self._sess_lookup(sid, cid, self.sessions_clock())
        hit = self._internal_hit(list(names) + ([s.cred] if s is not None else []))
        if hit is not None:         # audited (hidden); the answer below is the ordinary scope miss
            self._log_internal_refusal(hit, "session_call", source, peer, client)
        if s is None or not active:
            state = state if active else "unknown"
            msg, code, http = ENDED[state]
            self._log_refusal("c:" + cid, session=None, reason_class=state, client_id=cid,
                              client_name=client["name"], method=method[:16], host=shown)
            raise SessionError(msg, code, http)
        if getattr(s, "kind", "http") != "http":        # a WebSocket session's id is not an http session's
            s, state = None, "unknown"
            msg, code, http = ENDED["unknown"]
            self._log_refusal("c:" + cid, session=None, reason_class="unknown", client_id=cid,
                              client_name=client["name"], method=method[:16], host=shown)
            raise SessionError(msg, code, http)
        with s.lock:
            have = frozenset(s.captures)
        sc_now = None if self._internal_hit([s.cred]) else self.cfg["secrets"].get(s.cred)
        problem = scope_problem(s, None if sc_now is None else {**sc_now, "allowed_hosts": self.allowed_entries(s.cred)},
                                names, method, spec, have, self.dest_guard.port_ok)   # no lock held
        if problem is None:
            with self._sess_lock:                       # charge the call: re-check life and cap atomically
                s2, state = self._sess_lookup(sid, cid, self.sessions_clock())
                if s2 is not s:
                    problem = ("missing", state)
                elif s.calls >= s.max_calls:
                    problem = ("max_calls", f"this session used all {s.max_calls} of its calls; open a new one")
                else:
                    s.calls += 1
                    calls_now, max_calls = s.calls, s.max_calls
        if problem is not None:
            kind, text = problem
            if kind == "missing":
                msg, code, http = ENDED[text]
                self._log_refusal("c:" + cid, session=None, reason_class=text, client_id=cid,
                                  client_name=client["name"], method=method[:16], host=shown)
                raise SessionError(msg, code, http)
            self._refuse(client, s, kind, text, method=method[:16], host=shown)
        req = self._new_request("http", list(names), {
            "method": method, "url": spec["url"], "headers": dict(spec["headers"]), "body": spec.get("body"),
            "body_b64": spec.get("body_b64"), "capture_expr": expr, **({"download": True} if download else {})},
            source, CALL_TIMEOUT_S, peer, client)
        req.session = s
        if download:
            req.download_sid = sid          # the relay looks the session up again (download_session)
        req.sess_state = {"sent": False}
        req.status = "running"      # never "pending": a session call is not waiting for anyone and no one can decide it
        with self._lock:
            self._expire_locked()                       # prune old requests (and their results) on this path too
            self._drop_old_results(s)
            self._by_id[req.id] = req       # no nonce: there is no approval link for a session call
        self.audit("requested", req)
        self._retain_details(req)
        # the broker keeps no copy of the body or headers once the details are retained: only the call itself holds them
        req.call_spec, req.spec = req.spec, {"method": method, "url": req.spec["url"], "headers": {}, "body": None,
                                             "body_b64": None, **({"download": True} if download else {})}
        self.audit("session_used", req, session=s.pid, host=shown or "", calls=calls_now, max_calls=max_calls,
                   left_s=max(0, int(s.expires - self.sessions_clock())))
        try:
            result = self._release(req)
        except Exception as e:  # noqa: BLE001 -- the request must always settle; never repeat the text
            req.call_spec = None
            if not req.sess_state["sent"]:          # it never left the broker: do not charge it, but meter and audit it
                with self._sess_lock:
                    if not s.dead:
                        s.calls = max(0, s.calls - 1)
                self._log_refusal(s.pid, session=s.pid, reason_class="presend", client_id=cid,
                                  client_name=client["name"], method=method[:16], host=shown)
                self._meter_refusal(s)
            if isinstance(e, SessionError):         # ended mid-flight, or refused before sending: the fixed text
                self._finish(req, "failed", error=str(e), via="session")
                raise
            if getattr(e, "public", None):
                err = e.public
            elif isinstance(e, BackendError):
                err = "release failed (credential store)"
            else:
                err = "upstream call failed (" + ("connection" if coarse_class(e) == "destination not allowed"
                                                  else coarse_class(e)) + ")"
            self._finish(req, "failed", error=err, via="session")
            return req
        req.call_spec = None
        self._finish(req, "approved", result=result, via="session")
        return req

    def _drop_old_results(self, s):
        """Keep at most MAX_RETAINED_RESULTS uncollected results per session: the oldest are discarded (their
        request turns into a failure the owner can read) so a client that never polls cannot pin memory.
        Call with self._lock held."""
        mine = sorted((r for r in self._by_id.values() if r.session is s and r.result is not None),
                      key=lambda r: r.created)
        for r in mine[:max(0, len(mine) - MAX_RETAINED_RESULTS + 1)]:
            r.result, r.status, r.error = None, "failed", "result discarded: it was not collected in time"

    def _session_http(self, req, env):
        """Execute one session call (called from _release with the credential values read)."""
        from . import broker as broker_mod
        s, t0 = req.session, clock_mod.now()
        sc = self.cfg["secrets"].get(req.names[0]) or {}
        try:
            out, info = run_http(s, req.call_spec, env, self._tls_policy(req.names), set(sc.get("allowed_hosts") or []),
                                 lambda tls: broker_mod._opener_for(tls, self.dest_guard, self._dest_entries(req.names)),
                                 lambda: self.sessions_clock(), req.sess_state,
                                 secret_env_values=self.secret_values(req.names, env))
            with s.lock:                            # last look: nothing survives a revoke, close or the deadline
                _alive(s, self.sessions_clock)
        except SessionError:
            raise
        except Exception as e:  # noqa: BLE001 -- class only, never the exception's text
            with s.lock:                            # revoked, closed or past the deadline: say so (exit 7), not a timeout
                _alive(s, self.sessions_clock)
            if isinstance(e, masking.RefusedBody):
                self.audit("http_executed", req, upstream_status=e.status, response_bytes=0,
                           refused=e.refused, duration_ms=int((clock_mod.now() - t0) * 1000), session=s.pid)
                err = OSError("upstream call failed (" + e.label + ")")
                err.public = "upstream call failed (" + e.label + ")"
                raise err from None
            real = coarse_class(e)
            cls = "connection" if real == "destination not allowed" else real    # the agent never learns a guard refusal
            self.audit("http_failed", req, error=cls, reason_class=real, session=s.pid)
            err = OSError("upstream call failed (" + cls + ")")
            err.public = "upstream call failed (" + cls + ")"
            raise err from None
        over = info.pop("_over_budget", False)
        self.audit("http_executed", req, masked_over_budget=over, upstream_status=out["status"], response_bytes=out["body_bytes"],
                   duration_ms=int((clock_mod.now() - t0) * 1000), session=s.pid)
        left = max(0, int(s.expires - self.sessions_clock()))
        return {"http": out, "session": {**info, "calls_left": max(0, s.max_calls - s.calls), "expires_in": left}}

    def download_session(self, sid, cid):
        """The live http session `sid` of client `cid`, for redeeming a session download ticket; SessionError (the
        fixed ended/unknown text) when it is gone, another client's, a WebSocket session or past its deadline.
        The call was charged when the ticket was issued: this charges nothing."""
        with self._sess_lock:
            s, state = self._sess_lookup(sid, cid, self.sessions_clock())
        if s is None or getattr(s, "kind", "http") != "http" or not self.clients.is_active(cid):
            raise SessionError(*ENDED[state if s is None and state in ENDED else "unknown"])
        with s.lock:
            _alive(s, self.sessions_clock)
        return s

    def download_started(self, s):
        """A relay is using session `s`: a revoke or close finds it even after it ended (its deadline passed)."""
        with self._sess_lock:
            _, n = self._sess_downloads.get(id(s), (s, 0))
            self._sess_downloads[id(s)] = (s, n + 1)

    def download_done(self, s):
        with self._sess_lock:
            _, n = self._sess_downloads.get(id(s), (s, 1))
            if n <= 1:
                self._sess_downloads.pop(id(s), None)
            else:
                self._sess_downloads[id(s)] = (s, n - 1)

    def _stop_downloads_locked(self, match):
        """Mark every session a relay is using that `match`es as stopped (call with _sess_lock held)."""
        for s, _ in self._sess_downloads.values():
            if match(s):
                s.stop_requested = True

    @staticmethod
    def download_stopped(s):
        """True when a running download of session `s` must stop: revoked or closed (even after its deadline
        passed) or ended by the broker for too many refusals. A deadline alone never stops it."""
        return s.stop_requested or (s.dead and s.end_reason in ("revoked", "closed", "ended"))

    def refund_download_call(self, sid):
        """Give back the call a session download ticket was charged when nothing was sent for it (the ticket was
        never redeemed, or the relay stopped before sending). Nothing for an ended session or an unknown id."""
        if not isinstance(sid, str) or not SID_RE.match(sid):
            return
        with self._sess_lock:
            s = self._sess.get(self._skey(sid))
            if s is not None and not s.dead and hmac.compare_digest(s.id.encode(), sid.encode()):
                s.calls = max(0, s.calls - 1)

    # -- ending ----------------------------------------------------------------------
    def session_close(self, sid, client):
        """The agent closes its own session. Returns "done" when it was open; otherwise the lookup
        state (unknown for another client's or a made-up id, expired/closed/revoked for the owner's)."""
        cid, now = client["id"], self.sessions_clock()
        with self._sess_lock:
            s, state = self._sess_lookup(sid, cid, now)
            if s is None:       # ended already: a download it started still stops
                if isinstance(sid, str):
                    self._stop_downloads_locked(lambda x: x.cid == cid and hmac.compare_digest(x.id.encode(), sid.encode()))
                return state
            self._sess_end_locked(s, "closed", now)
        return "done"

    def session_status(self, sid, client):
        cid, now = client["id"], self.sessions_clock()
        with self._sess_lock:
            s, state = self._sess_lookup(sid, cid, now)
            if s is None:
                return state, None
            if getattr(s, "kind", "http") == "ws" and not self._ws_scope_ok(s):    # same as every other use
                self._sess_end_locked(s, "revoked", now, actor="scope_recheck")
                return "revoked", None
            info = {"expires_in": max(0, int(s.expires - now)), "calls_left": max(0, s.max_calls - s.calls),
                    "calls": s.calls, "max_calls": s.max_calls, "hosts": list(s.hosts),
                    "methods": list(s.methods), "names": [s.cred]}
            if getattr(s, "kind", "http") == "ws":     # counts only: never any frame content
                info.update(kind="ws", frames_out=s.frames_out, bytes_out=s.bytes_out, frames_in=s.conn.frames_in,
                            bytes_in=s.conn.bytes_in, queued=len(s.queue), connected=s.finished is None)
            return "ok", info

    def revoke_session(self, pid, actor, peer=None, client_ip=None):
        """The human revokes one session (by its public prefix). True when it was active."""
        now = self.sessions_clock()
        with self._sess_lock:
            s = next((x for x in self._sess.values() if x.pid == pid), None)
            if s is None:       # ended already (its deadline passed): a download it started still stops
                self._stop_downloads_locked(lambda x: x.pid == pid)
                return False
            self._sess_end_locked(s, "revoked", now, actor=actor, peer=peer, client_ip=client_ip)
        return True

    def revoke_client_sessions(self, cid, actor):
        """Every session of a revoked client ends now. Returns how many."""
        now = self.sessions_clock()
        with self._sess_lock:
            mine = [s for s in self._sess.values() if s.cid == cid]
            for s in mine:
                self._sess_end_locked(s, "revoked", now, actor=actor)
        return len(mine)
