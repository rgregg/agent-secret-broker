"""APNs: approval prompts to the iOS approver app, with a delivery receipt per device.

The `apns` notify transport sends each prompt to every iPhone the approver registered through the approver API
(`/v1/approver/devices`), straight to Apple's push service: token-based authentication (an ES256 JWT signed with the
team's `.p8` key), HTTP/2, priority 10, `interruption-level: time-sensitive`.

What crosses Apple is what Web Push sends today: the title and the credential names, plus the request id, the risk
level and a receipt nonce. Never the summary, target, details, URL or the shared action token: the app decides
through `/v1/approver/decide` with its own OIDC token, like the Mac app (`carries_token = False`).

Each approval prompt carries a fresh 128-bit receipt nonce for that device and request. The app's Notification
Service Extension posts it back (`POST /v1/approver/receipt`, no bearer token), so the broker knows the prompt reached
that iPhone. The nonce is registered before the push goes out, so a receipt faster than Apple's answer still counts.

The watchdog follows only a device whose receipts reach the broker (one receipt arms it): a prompt with no receipt
after `receipt_s` is audited `apns_unconfirmed` and, once, sent again, unless the request settled meanwhile. A device
that misses DISARM_AFTER prompts in a row is no longer followed (`apns_watch_stopped`) until its next receipt, so an
iPhone that cannot reach the broker (Tailscale off) is not sent every prompt twice. A notice that is not an approval
prompt (YOLO mode, a client enrollment: `Notification.prompt` False) carries no nonce and is never resent.

Stale prompts. When a request settles, each iPhone that got it is sent a background push (`content-available`) so
the app removes the prompt. iOS treats those as a hint: it throttles them, may hold them for hours, and never
delivers them to an app the user swiped away. So every prompt also carries `gone`, the ids of the requests this
transport pushed that settled recently (newest GONE_MAX, at most GONE_KEEP_S old), and the app's Notification Service
Extension, which runs for every prompt whatever the app's state, removes their notifications before the new one is
shown. The background push carries the same list, so the one iOS lets through clears the ones it dropped.

Devices live in a small JSON file next to the audit log (`apns_devices.json`, mode 0600); a device token is not a
secret, but it is all anyone needs to push to that phone with the team's key, so it is never shown or logged.
"""
import base64
import collections
import hmac
import json
import os
import re
import secrets
import socket
import ssl
import threading
import time

from . import notify

HOSTS = {"production": "api.push.apple.com", "sandbox": "api.sandbox.push.apple.com"}
ENVIRONMENTS = tuple(HOSTS)
TOKEN_RE = re.compile(r"[0-9a-f]{64,200}")          # a device token, as hex (32 bytes today)
TEAM_RE = re.compile(r"[A-Z0-9]{10}")               # team id and key id
TOPIC_RE = re.compile(r"[A-Za-z0-9-]+(\.[A-Za-z0-9-]+)+")
REASON_RE = re.compile(r"[A-Za-z]{1,64}")           # Apple's `reason` (BadDeviceToken, ...)
NONCE_RE = re.compile(r"[A-Za-z0-9_-]{16,64}")
DEVICE_ID_RE = re.compile(r"[A-Za-z0-9_-]{8,32}")
NAME_MAX = 64
MAX_DEVICES = 10                # per approver
JWT_MAX_AGE_S = 50 * 60         # Apple refuses a token older than 60 min, and one renewed more often than every 20
RECEIPT_S = 30
RECEIPT_S_RANGE = (5, 300)
MAX_OUTSTANDING = 2000          # pushes waiting for a receipt (oldest dropped)
MAX_CONFIRMED = 2000            # receipts remembered, so a duplicate (after a resend) is not audited twice
RECEIPT_KEEP_S = 900            # a late receipt still confirms (and arms) its device this long after the push
GONE_MAX = 40                   # settled request ids each prompt carries (22 characters each: about 1 KB of the 4 KB)
GONE_KEEP_S = 24 * 3600         # ... settled at most this long ago
DISARM_AFTER = 3                # prompts in a row without a receipt: stop following (and resending to) the device
TOKEN_RENEW_MIN_S = 20 * 60     # Apple refuses provider tokens renewed more often (TooManyProviderTokenUpdates)
RECEIPT_MISS_LIMIT_PER_MIN = 60  # unknown receipts per peer before 429 (a real receipt is never counted)
MAX_MISS_PEERS = 256
WATCH_TICK_S = 5
SEND_TIMEOUT_S = 10
# Apple's "this token is no longer active" (with 410): the device is removed, unless it registered again since
# Apple's timestamp. Other refusals (BadDeviceToken, DeviceTokenNotForTopic: a wrong environment or topic) are
# audited and keep the device, so a config typo cannot wipe every registration.
GONE_REASONS = ("Unregistered",)
TOKEN_REASONS = ("ExpiredProviderToken", "InvalidProviderToken")
# What the extension says the device can do with the alert (PR #122's display-ack vocabulary).
ALERTS = ("shown", "breaks_focus", "silenced", "unknown")
RESOLVED_TITLES = {"approved": "Approved", "denied": "Denied", "expired": "Expired", "failed": "Failed"}

# The banner categories: the Mac app's (PendingRequest.bannerButtons). The iOS app registers each of these; its
# Approve button needs the iPhone unlocked, whatever the risk.
CATEGORIES = {
    "approve_deny": "ASB_APPROVE_DENY",
    "deny": "ASB_DENY",
    "none": "ASB_NONE",
    "review": "ASB_REVIEW",
    "review_only": "ASB_REVIEW_ONLY",
    "enter_value": "ASB_ENTER_VALUE",
    "enter_value_only": "ASB_ENTER_VALUE_ONLY",
}
# design v2: "Allow N min" + Deny, for an app that registered with the `grant` feature (DEVICE_FEATURES). One category
# per duration (iOS action titles are fixed per category): ASB_GRANT_DENY_<minutes>, 1..GRANT_MINUTES_MAX. A device
# without the feature gets ASB_APPROVE_DENY for the same prompt (downgrade).
GRANT_PREFIX = "ASB_GRANT_DENY_"
GRANT_MINUTES_MAX = 60
DEVICE_FEATURES = ("grant", "quick")

# The quick prompt (quickprompt), for an app that registered with the `quick` feature: the main button, then Deny,
# then "More options" (opens the app on the request), in one category each:
#   ASB_Q_GRANT_<minutes>  "Allow for N min"        ASB_Q_APPROVE  "Approve"
#   ASB_Q_ENTER            "Open to enter value"    ASB_Q_NONE     no main button
# each with a `_ND` twin without Deny (the action policy turned Deny off). The push's `asb.q` is the main button
# (approver_api.apns_quick): {"a": the action id the app sends as it is, and for a kind with a review "r": the digest
# it sends as `reviewed`, "c": false (a review with a second question gets no main button: the push cannot show the
# question; the expanded card does, and adds it)}. A device without the feature gets the older
# category for the same prompt (`downgrade`).
QUICK_PREFIX = "ASB_Q_"


def grant_category(minutes):
    return f"{GRANT_PREFIX}{int(minutes)}" if 1 <= int(minutes) <= GRANT_MINUTES_MAX else None


def quick_category(action, deny=True):
    """The quick prompt's category for main action id `action` (`grant:risk:<minutes>`, `approve`, `enter`, None)."""
    if action and action.startswith("grant:"):
        m = int(action.rsplit(":", 1)[1])
        main = f"GRANT_{m}" if 1 <= m <= GRANT_MINUTES_MAX else "APPROVE"
    else:
        main = {"approve": "APPROVE", "enter": "ENTER"}.get(action, "NONE")
    return f"{QUICK_PREFIX}{main}{'' if deny else '_ND'}"


def downgrade(category, device):
    """The category `device` can show: a grant category only for an app that said it has them."""
    if category.startswith(GRANT_PREFIX) and "grant" not in (device.get("features") or ()):
        return CATEGORIES["approve_deny"]
    return category


_KEYS = frozenset({"type", "team_id", "key_id", "key_file", "topic", "receipt_s", "resend_unconfirmed", "actions"})


class ApnsError(Exception):
    pass


# -- config ------------------------------------------------------------------------------------------------------
def parse_config(sp, field, read_secret):
    """Validate one `notify` entry of type `apns` -> dict with the loaded key. Raises ValueError naming the field."""
    if not isinstance(sp, dict):
        raise ValueError(f"{field} must be an object")
    for k in sp:
        if k not in _KEYS:
            raise ValueError(f"{field}.{k} is not a known option")
    for k in ("team_id", "key_id"):
        if not isinstance(sp.get(k), str) or not TEAM_RE.fullmatch(sp[k]):
            raise ValueError(f"{field}.{k} must be the 10-character id Apple shows (A-Z, 0-9)")
    topic = sp.get("topic")
    if not isinstance(topic, str) or len(topic) > 155 or not TOPIC_RE.fullmatch(topic):
        raise ValueError(f"{field}.topic must be the iOS app's bundle id")
    if not isinstance(sp.get("key_file"), str) or not sp["key_file"]:
        raise ValueError(f"{field}.key_file must be the path of the APNs auth key (.p8)")
    try:
        pem = read_secret(sp["key_file"])
    except OSError:
        raise ValueError(f"{field}.key_file is missing or unreadable") from None
    except ValueError:          # UnicodeDecodeError: a binary (DER) file, never the PEM Apple gives
        raise ValueError(f"{field}.key_file is not a PEM private key (the .p8 file Apple gives)") from None
    key = load_key(pem, f"{field}.key_file")
    rs = sp.get("receipt_s", RECEIPT_S)
    if isinstance(rs, bool) or not isinstance(rs, int) or not RECEIPT_S_RANGE[0] <= rs <= RECEIPT_S_RANGE[1]:
        raise ValueError(f"{field}.receipt_s must be a whole number of seconds from {RECEIPT_S_RANGE[0]} "
                         f"to {RECEIPT_S_RANGE[1]}")
    resend = sp.get("resend_unconfirmed", True)
    if not isinstance(resend, bool):
        raise ValueError(f"{field}.resend_unconfirmed must be true or false")
    return {"team_id": sp["team_id"], "key_id": sp["key_id"], "topic": topic, "key": key,
            "receipt_s": rs, "resend_unconfirmed": resend}


def load_key(pem, field="key_file"):
    """The `.p8` text -> an EC P-256 private key. Raises ValueError naming `field` (never the key text)."""
    from cryptography.hazmat.primitives.asymmetric import ec
    from cryptography.hazmat.primitives.serialization import load_pem_private_key
    try:
        key = load_pem_private_key(pem.encode() if isinstance(pem, str) else pem, password=None)
    except (ValueError, TypeError):
        raise ValueError(f"{field} is not a PEM private key (the .p8 file Apple gives)") from None
    if not isinstance(key, ec.EllipticCurvePrivateKey) or key.curve.name != "secp256r1":
        raise ValueError(f"{field} must be an APNs auth key (EC P-256)")
    return key


# -- the provider token ------------------------------------------------------------------------------------------
def _b64(raw):
    return base64.urlsafe_b64encode(raw).rstrip(b"=").decode()


class ProviderToken:
    """The ES256 JWT APNs wants in `authorization: bearer`, renewed every JWT_MAX_AGE_S (or after Apple refuses it)."""

    def __init__(self, team_id, key_id, key, clock=time.time):
        self.team_id, self.key_id, self._key, self._clock = team_id, key_id, key, clock
        self._lock = threading.Lock()
        self._token, self._at = None, 0.0

    def get(self):
        with self._lock:
            now = self._clock()
            if self._token is None or now - self._at >= JWT_MAX_AGE_S:
                self._token, self._at = self._make(int(now)), now
            return self._token

    def invalidate(self):
        with self._lock:
            self._token = None

    def renew(self, min_age=TOKEN_RENEW_MIN_S):
        """After Apple refused the token: drop it, so the next `get` makes a new one, unless it is younger than
        `min_age` (a new one would be refused as too frequent, and a wrong key id fails every time). True when the
        next `get` gives a new token."""
        with self._lock:
            if self._token is not None and self._clock() - self._at < min_age:
                return False
            self._token = None
            return True

    def _make(self, iat):
        from cryptography.hazmat.primitives import hashes
        from cryptography.hazmat.primitives.asymmetric import ec
        from cryptography.hazmat.primitives.asymmetric.utils import decode_dss_signature
        head = _b64(json.dumps({"alg": "ES256", "kid": self.key_id}, separators=(",", ":")).encode())
        body = _b64(json.dumps({"iss": self.team_id, "iat": iat}, separators=(",", ":")).encode())
        der = self._key.sign(f"{head}.{body}".encode(), ec.ECDSA(hashes.SHA256()))
        r, s = decode_dss_signature(der)
        return f"{head}.{body}.{_b64(r.to_bytes(32, 'big') + s.to_bytes(32, 'big'))}"


# -- HTTP/2 ------------------------------------------------------------------------------------------------------
class H2Sender:
    """A minimal HTTP/2 client for APNs: one connection per host, kept open and reused, reopened after any error or
    GOAWAY. Requests to a host are serialized (a few prompts a minute need no concurrency). Never follows proxies
    or environment settings; certificates are verified against the system roots."""

    def __init__(self, timeout=SEND_TIMEOUT_S):
        self.timeout = timeout
        self._conns = {}            # host -> (socket, H2Connection)
        self._locks = collections.defaultdict(threading.Lock)
        self._context = None        # the TLS context (tests give one trusting a local server)

    @staticmethod
    def _address(host):
        return host, 443

    def __call__(self, host, path, headers, body):
        """POST and return (status, headers, body). A kept-open connection the service has since closed (APNs drops
        idle ones) fails on first use: that is retried once on a new connection."""
        with self._locks[host]:
            reused = host in self._conns
            try:
                return self._post(host, path, headers, body)
            except Exception as e:
                self._close(host)
                # A timeout may come after Apple took the push: retrying it could show the prompt twice.
                if not reused or isinstance(e, TimeoutError):
                    raise
            try:
                return self._post(host, path, headers, body)
            except Exception:
                self._close(host)
                raise

    def _connect(self, host):
        import h2.config
        import h2.connection
        ctx = self._context
        if ctx is None:
            ctx = ssl.create_default_context()
            ctx.set_alpn_protocols(["h2"])
        sock = socket.create_connection(self._address(host), timeout=self.timeout)
        try:
            tls = ctx.wrap_socket(sock, server_hostname=host)
        except Exception:
            sock.close()
            raise
        if tls.selected_alpn_protocol() != "h2":
            tls.close()
            raise ApnsError("the push service did not offer HTTP/2")
        conn = h2.connection.H2Connection(config=h2.config.H2Configuration(client_side=True,
                                                                           header_encoding="utf-8"))
        conn.initiate_connection()
        tls.sendall(conn.data_to_send())
        self._conns[host] = (tls, conn)
        return tls, conn

    def _close(self, host):
        got = self._conns.pop(host, None)
        if got is not None:
            try:
                got[0].close()
            except OSError:
                pass

    def _post(self, host, path, headers, body):
        import h2.events
        tls, conn = self._conns.get(host) or self._connect(host)
        tls.settimeout(self.timeout)
        sid = conn.get_next_available_stream_id()
        conn.send_headers(sid, [(":method", "POST"), (":scheme", "https"), (":authority", host),
                                (":path", path)] + list(headers.items()))
        conn.send_data(sid, body, end_stream=True)
        tls.sendall(conn.data_to_send())
        status, rheaders, data, done = None, {}, b"", False
        while not done:
            raw = tls.recv(65535)
            if not raw:
                raise ApnsError("the push service closed the connection")
            for ev in conn.receive_data(raw):
                if isinstance(ev, h2.events.ResponseReceived) and ev.stream_id == sid:
                    rheaders = {k: v for k, v in ev.headers}
                    status = int(rheaders.get(":status", "0"))
                elif isinstance(ev, h2.events.DataReceived) and ev.stream_id == sid:
                    data += ev.data
                    conn.acknowledge_received_data(ev.flow_controlled_length, sid)
                elif isinstance(ev, h2.events.StreamEnded) and ev.stream_id == sid:
                    done = True
                elif isinstance(ev, h2.events.StreamReset) and ev.stream_id == sid:
                    raise ApnsError("the push service reset the stream")
                elif isinstance(ev, h2.events.ConnectionTerminated):
                    self._conns.pop(host, None)         # GOAWAY: this answer may still complete; reconnect next time
            out = conn.data_to_send()
            if out:
                tls.sendall(out)
            if len(data) > 65536:
                raise ApnsError("the push service's answer is too long")
        if host not in self._conns:
            try:
                tls.close()
            except OSError:
                pass
        return status, rheaders, data


# -- devices ------------------------------------------------------------------------------------------------------
def clean_name(s):
    """A device's display name: printable, at most NAME_MAX characters."""
    s = "".join(ch for ch in str(s or "") if ch.isprintable())
    return s.strip()[:NAME_MAX] or "iPhone"


class DeviceStore:
    """The registered iPhones, in a JSON file. Thread-safe; every write is atomic (temp file + rename)."""

    def __init__(self, path, clock=time.time):
        self._path, self._clock = path, clock
        self._lock = threading.Lock()

    def _load(self):
        try:
            with open(self._path) as f:
                data = json.load(f)
        except FileNotFoundError:
            return {"devices": []}
        except ValueError:          # corrupt: keep it aside rather than overwrite it on the next save
            try:
                os.replace(self._path, f"{self._path}.corrupt")
            except OSError:
                pass
            return {"devices": []}
        except OSError:
            return {"devices": []}
        devs = data.get("devices") if isinstance(data, dict) else None
        return {"devices": [d for d in devs if isinstance(d, dict) and TOKEN_RE.fullmatch(str(d.get("token", "")))]
                if isinstance(devs, list) else []}

    def _save(self, data):
        tmp = f"{self._path}.tmp"
        fd = os.open(tmp, os.O_WRONLY | os.O_CREAT | os.O_TRUNC, 0o600)
        with os.fdopen(fd, "w") as f:
            json.dump(data, f, indent=1)
        os.replace(tmp, self._path)

    def add(self, user, token, environment, name, features=()):
        """Register (or refresh) a device -> (device id, created). Raises ValueError on a bad value or too many.
        `features`: what the app can show (DEVICE_FEATURES; unknown ones are dropped); re-registering replaces it."""
        token = str(token or "").lower()
        if not TOKEN_RE.fullmatch(token):
            raise ValueError("token")
        if environment not in ENVIRONMENTS:
            raise ValueError("environment")
        name = clean_name(name)
        features = sorted({f for f in features or () if f in DEVICE_FEATURES})
        now = int(self._clock())
        with self._lock:
            data = self._load()
            for d in data["devices"]:
                if d["token"] == token:
                    d.update(user=user, environment=environment, name=name, updated=now, features=features)
                    self._save(data)
                    return d["id"], False
            if sum(1 for d in data["devices"] if d.get("user") == user) >= MAX_DEVICES:
                raise ValueError("too_many")
            did = secrets.token_urlsafe(9)
            data["devices"].append({"id": did, "user": user, "token": token, "environment": environment,
                                    "name": name, "features": features, "created": now, "updated": now,
                                    "last_ok": None,
                                    "last_error": None, "last_receipt": None})
            self._save(data)
            return did, True

    def remove(self, did, user=None):
        """Forget a device by id (only `user`'s when given). True if one was removed."""
        with self._lock:
            data = self._load()
            keep = [d for d in data["devices"] if not (d["id"] == did and (user is None or d.get("user") == user))]
            if len(keep) == len(data["devices"]):
                return False
            data["devices"] = keep
            self._save(data)
            return True

    def all(self):
        """Every device, token included (for sending only)."""
        with self._lock:
            return [dict(d) for d in self._load()["devices"]]

    def get(self, did):
        return next((d for d in self.all() if d["id"] == did), None)

    def view(self, user=None):
        """What the app and the dashboard may show: never the token."""
        return [{k: d.get(k) for k in ("id", "name", "environment", "features", "created", "last_ok", "last_error",
                                       "last_receipt", "unconfirmed_since")}
                for d in self.all() if user is None or d.get("user") == user]

    def record(self, did, **fields):
        """Update `last_ok`, `last_error` or `last_receipt` of a device (no-op if it is gone)."""
        self.update(did, lambda d: d.update(fields))

    def update(self, did, fn):
        """Apply `fn(device dict)` to a device and save -> fn's result, or None if the device is gone."""
        with self._lock:
            data = self._load()
            for d in data["devices"]:
                if d["id"] == did:
                    out = fn(d)
                    self._save(data)
                    return out
            return None

    def remove_if_stale(self, did, gone_at):
        """Remove a device Apple says is gone since `gone_at` (epoch seconds, or None), unless it registered again
        after that. True if it was removed."""
        with self._lock:
            data = self._load()
            keep = [d for d in data["devices"]
                    if not (d["id"] == did and (gone_at is None or (d.get("updated") or 0) <= gone_at))]
            if len(keep) == len(data["devices"]):
                return False
            data["devices"] = keep
            self._save(data)
            return True


def store_from_config(cfg):
    base = os.path.dirname(os.path.abspath(cfg.get("audit_log") or "/data/audit.jsonl"))
    return DeviceStore(os.path.join(base, "apns_devices.json"))


# -- the transport ------------------------------------------------------------------------------------------------
class ApnsNotifier:
    """The `apns` notify transport (see the module docstring).

    `send` raises NotifyError only when no registered device accepted the push. The broker attaches itself
    (`attach`) so the transport can audit, pick each prompt's buttons with the Mac app's rules, and tell an approval
    prompt from a notice."""
    type_name = "apns"
    supports_actions = ("approve", "deny")
    carries_token = False           # the app decides through the approver API, never with the shared token

    def __init__(self, store, cfg, sender=None, clock=time.time, autostart=True):
        self.store = store
        self.cfg = cfg
        self.topic = cfg["topic"]
        self.receipt_s = cfg["receipt_s"]
        self.resend = cfg["resend_unconfirmed"]
        self.provider = ProviderToken(cfg["team_id"], cfg["key_id"], cfg["key"], clock=clock)
        self._send = sender or H2Sender()
        self._clock = clock
        self._autostart = autostart
        self._log = None
        self.action_policy = None       # None: the global notify_actions (notify.build sets the app banner policy)
        self.category_for = None        # (rid, action ids) -> category id; set by attach
        self.quick_for = None           # rid -> (quick category, main action id) or None; set by attach
        self.is_request = None          # rid -> whether it is a request the broker knows; set by attach
        self._lock = threading.Lock()
        # (rid, device id) -> {"nonce", "t", "attempt", "n", "category", "watch", "checked", "open", "status"}:
        # pushes sent with a receipt nonce and not confirmed yet (kept RECEIPT_KEEP_S for a late receipt)
        self._waiting = collections.OrderedDict()
        self._confirmed = collections.OrderedDict()  # (rid, device id) -> nonce
        self._sent = collections.OrderedDict()       # rid -> [device ids], until resolved
        self._gone = collections.OrderedDict()       # rid -> when it settled: pushed requests that settled (GONE_MAX)
        self._misses = collections.OrderedDict()     # peer -> {"t", "n"}: unknown receipts this minute
        self._thread = None

    def attach(self, broker):
        """Called by the broker when this transport becomes one of its notifier's leaves."""
        from . import approver_api
        self._log = broker.log
        self.category_for = lambda rid, ids: approver_api.apns_category(broker, rid, ids)
        self.quick_for = lambda rid: approver_api.apns_quick(broker, rid, self.action_policy)
        self.is_request = lambda rid: rid in broker._by_id

    def log(self, event, **fields):
        if self._log is not None:
            try:
                self._log(event, **fields)
            except Exception:   # noqa: BLE001 -- auditing never fails a send
                pass

    # -- sending ---------------------------------------------------------------------------------------------
    def is_prompt(self, n):
        """An approval prompt (someone waits on a decision), not a notice such as YOLO mode's or an enrollment's."""
        if not getattr(n, "prompt", True):
            return False
        if self.is_request is not None:
            try:
                return bool(self.is_request(n.rid))
            except Exception:   # noqa: BLE001
                return True
        return True

    def category(self, n):
        ids = [a.id for a in n.actions]
        if self.category_for is not None:
            try:
                return self.category_for(n.rid, ids)
            except Exception:   # noqa: BLE001 -- a failure here falls back to the policy's buttons
                pass
        return category_for_buttons(ids)

    def quick(self, n):
        """(category, main button) of the quick prompt for `n` (approver_api.apns_quick), or None (then every device
        gets `category`)."""
        if self.quick_for is None:
            return None
        try:
            return self.quick_for(n.rid)
        except Exception:   # noqa: BLE001 -- a failure here falls back to the older categories
            return None

    def payload(self, n, device_id, nonce, category, quick_action=None):
        body = ", ".join(n.names) if n.names else "Waiting for your approval: open it to read and decide"
        alert = {"title": n.title[:120], "body": body[:200]}
        if getattr(n, "description", "") and getattr(n, "credential", ""):
            # design v2: credential / "{Risk} risk · {machine}" / what the agent is trying to do (long form, 4 lines)
            from . import prompt as prompt_mod
            alert = {"title": prompt_mod.clip_middle(n.credential, prompt_mod.TITLE_MAX),
                     "subtitle": f"{prompt_mod.risk_word(n.risk)} · {n.machine}"[:80],
                     "body": ("AI: " if n.ai else "") + prompt_mod.cut_words(n.description, 136 if n.ai else 140)}
        return {"aps": {"alert": alert, "category": category,
                        "interruption-level": "time-sensitive", "mutable-content": 1, "thread-id": "asb",
                        "sound": "default"},
                "asb": {"v": 1, "id": n.rid, "dev": device_id, "rc": nonce,
                        "risk": n.risk if n.risk in notify.RISK_LEVELS else None, **self._gone_field(n.rid),
                        **({"q": quick_action} if category.startswith(QUICK_PREFIX) and quick_action else {})}}

    def gone(self, now=None):
        """The ids of pushed requests that settled in the last GONE_KEEP_S, newest first."""
        now = self._clock() if now is None else now
        with self._lock:
            return [rid for rid, t in reversed(self._gone.items()) if now - t <= GONE_KEEP_S]

    def _gone_field(self, rid=None):
        ids = [g for g in self.gone() if g != rid]
        return {"gone": ids} if ids else {}

    @staticmethod
    def notice_payload(n):
        """A notice: its own text, no buttons, no request id and no receipt nonce (the extension leaves it alone)."""
        body = n.text or ", ".join(n.names) or n.title
        return {"aps": {"alert": {"title": n.title[:120], "body": body[:200]}, "category": CATEGORIES["none"],
                        "interruption-level": "time-sensitive", "thread-id": "asb", "sound": "default"},
                "asb": {"v": 1, "notice": True}}

    def _post(self, device, payload, push_type, priority, expires_at, collapse_id=None):
        """One push -> (HTTP status, Apple's reason or None, Apple's timestamp in seconds or None). An expired or
        refused provider token is renewed and the push tried once more. Network errors raise ApnsError/OSError."""
        status, reason, ts = self._post_once(device, payload, push_type, priority, expires_at, collapse_id)
        if status == 403 and reason in TOKEN_REASONS and self.provider.renew():
            status, reason, ts = self._post_once(device, payload, push_type, priority, expires_at, collapse_id)
        return status, reason, ts

    def _post_once(self, device, payload, push_type, priority, expires_at, collapse_id):
        headers = {"authorization": f"bearer {self.provider.get()}", "apns-topic": self.topic,
                   "apns-push-type": push_type, "apns-priority": str(priority),
                   "apns-expiration": str(max(0, int(expires_at or 0)))}
        if collapse_id:
            headers["apns-collapse-id"] = collapse_id[:64]
        body = json.dumps(payload, separators=(",", ":")).encode()
        status, _hdrs, data = self._send(HOSTS[device["environment"]], f"/3/device/{device['token']}", headers, body)
        reason = ts = None
        if status != 200:
            try:
                got = json.loads(data or b"{}")
            except (ValueError, AttributeError):
                got = {}
            got = got if isinstance(got, dict) else {}
            r = got.get("reason")
            reason = r if isinstance(r, str) and REASON_RE.fullmatch(r) else None
            t = got.get("timestamp")
            ts = t / 1000 if isinstance(t, int) and not isinstance(t, bool) and t > 0 else None
        return status, reason, ts

    def _push_one(self, device, rid, payload, expires_at, collapse_id, attempt):
        """Send one alert to one device -> True when Apple accepted it. Failures are audited by status and reason."""
        try:
            status, reason, ts = self._post(device, payload, "alert", 10, expires_at, collapse_id=collapse_id)
        except Exception as e:  # noqa: BLE001 -- a network failure is a failed send, never a crash
            self.store.record(device["id"], last_error="network")
            self.log("apns_send_failed", id=rid, device=device["id"], status=None, reason=type(e).__name__,
                     attempt=attempt)
            return False
        if status == 200:
            self.store.record(device["id"], last_ok=int(self._clock()), last_error=None)
            return True
        if status == 410 or reason in GONE_REASONS:
            if self.store.remove_if_stale(device["id"], ts):
                self.log("apns_device_unregistered", id=rid, device=device["id"], status=status, reason=reason)
                return False
        self.store.record(device["id"], last_error=f"HTTP {status}" + (f" {reason}" if reason else ""))
        self.log("apns_send_failed", id=rid, device=device["id"], status=status, reason=reason, attempt=attempt)
        return False

    def send(self, n):
        devices = self.store.all()
        if not devices:
            raise notify.NotifyError("no iPhone is registered for APNs")
        if not self.is_prompt(n):
            payload = self.notice_payload(n)
            if not [d for d in devices if self._push_one(d, n.rid, payload, n.expires_at, n.tag, 1)]:
                raise notify.NotifyError("no registered iPhone accepted the push")
            return
        best = self.category(n)
        quick = self.quick(n)
        ok = []
        for d in devices:
            if quick is not None and "quick" in (d.get("features") or ()):
                category, qa = quick                        # the quick prompt (quickprompt)
            else:
                category, qa = downgrade(best, d), None     # an older app has no "Allow N min" category
            nonce = secrets.token_urlsafe(16)
            w = self._expect(n, d, nonce, category, quick_action=qa)    # before the send: a fast receipt may win
            if self._push_one(d, n.rid, self.payload(n, d["id"], nonce, category, qa), n.expires_at, n.tag, 1):
                ok.append(d["id"])
            else:
                with self._lock:
                    if self._waiting.get((n.rid, d["id"])) is w:
                        del self._waiting[(n.rid, d["id"])]
        if not ok:
            raise notify.NotifyError("no registered iPhone accepted the push")
        with self._lock:
            self._sent[n.rid] = ok
            self._sent.move_to_end(n.rid)
            while len(self._sent) > MAX_OUTSTANDING:
                self._sent.popitem(last=False)
        self._start()

    def _expect(self, n, device, nonce, category, attempt=1, quick_action=None):
        # Only a device whose receipts reach the broker (one has armed it) is watched; any other keeps its nonce
        # only so that a receipt is recognised (and arms it).
        w = {"nonce": nonce, "t": self._clock(), "attempt": attempt, "n": n, "category": category, "q": quick_action,
             "watch": attempt > 1 or bool(device.get("watched")), "checked": False, "open": True, "status": None}
        key = (n.rid, device["id"])
        with self._lock:
            self._waiting[key] = w
            self._waiting.move_to_end(key)
            while len(self._waiting) > MAX_OUTSTANDING:
                self._waiting.popitem(last=False)
        return w

    def resolved(self, n, status):
        """The request settled: its prompts are never sent again (a receipt still counts), and each device that got
        it is told (a background push, so the app removes the stale prompt; it alerts nothing). Never raises.
        iOS may throttle or drop that push, so the request also joins `gone`, which later prompts carry."""
        with self._lock:
            for k, w in self._waiting.items():
                if k[0] == n.rid:
                    w.update(open=False, status=status)
            dids = self._sent.pop(n.rid, None)
            if dids and status in RESOLVED_TITLES:
                self._gone[n.rid] = self._clock()
                self._gone.move_to_end(n.rid)
                while len(self._gone) > GONE_MAX:
                    self._gone.popitem(last=False)
        if not dids or status not in RESOLVED_TITLES:
            return
        for d in self.store.all():
            if d["id"] in dids:
                self._cleanup(d, n, status)

    def _cleanup(self, device, n, status):
        try:
            self._post(device, {"aps": {"content-available": 1},
                                "asb": {"v": 1, "id": n.rid, "tag": n.tag, "resolved": status,
                                        **self._gone_field(n.rid)}},
                       "background", 5, self._clock() + 120)
        except Exception:   # noqa: BLE001
            pass

    # -- receipts and the watchdog ---------------------------------------------------------------------------
    def receipt(self, rid, did, nonce, alert):
        """The extension's receipt -> True when it matches a push (also a repeat of one already counted). A
        matching receipt arms the device's watchdog and clears its missed prompts."""
        if alert not in ALERTS or not isinstance(nonce, str) or not NONCE_RE.fullmatch(nonce):
            return False
        key = (rid, did)
        with self._lock:
            w = self._waiting.get(key)
            if w is None:
                seen = self._confirmed.get(key)
                return seen is not None and hmac.compare_digest(seen, nonce)
            if not hmac.compare_digest(w["nonce"], nonce):
                return False
            del self._waiting[key]
            self._confirmed[key] = nonce
            while len(self._confirmed) > MAX_CONFIRMED:
                self._confirmed.popitem(last=False)
            now = self._clock()
            after_ms = int(max(0.0, now - w["t"]) * 1000)
            attempt = w["attempt"]

        def arm(d):
            was = d.get("unconfirmed_since")
            d.update(last_receipt=int(now), watched=True, missed_in_row=0, unconfirmed_since=None)
            return was
        was = self.store.update(did, arm)
        self.log("apns_delivered", id=rid, device=did, alert=alert, after_ms=after_ms, attempt=attempt,
                 **({"unconfirmed_since": was} if was else {}))
        return True

    def receipt_miss(self, peer):
        """A receipt that matched nothing, from `peer`. True when that peer is over RECEIPT_MISS_LIMIT_PER_MIN this
        minute (answer 429); `apns_receipt_flood` is audited once when it goes over. Real receipts never count."""
        now = self._clock()
        with self._lock:
            st = self._misses.get(peer)
            if st is None or now - st["t"] >= 60:
                st = self._misses[peer] = {"t": now, "n": 0}
            self._misses.move_to_end(peer)
            while len(self._misses) > MAX_MISS_PEERS:
                self._misses.popitem(last=False)
            st["n"] += 1
            n = st["n"]
        if n == RECEIPT_MISS_LIMIT_PER_MIN + 1:
            self.log("apns_receipt_flood", peer=peer, limit_per_min=RECEIPT_MISS_LIMIT_PER_MIN)
        return n > RECEIPT_MISS_LIMIT_PER_MIN

    def _missed(self, did, since, attempt):
        """A watched prompt got no receipt: mark the device unconfirmed since `since`; a first attempt counts a
        prompt missed in a row. Returns whether the device is still watched."""
        def mark(d):
            if not d.get("unconfirmed_since"):
                d["unconfirmed_since"] = int(since)
            stopped = None
            if attempt == 1:
                d["missed_in_row"] = int(d.get("missed_in_row") or 0) + 1
                if d.get("watched") and d["missed_in_row"] >= DISARM_AFTER:
                    d["watched"] = False
                    stopped = d["missed_in_row"]
            return bool(d.get("watched")), stopped
        got = self.store.update(did, mark)
        if got is None:
            return False
        watched, stopped = got
        if stopped:
            self.log("apns_watch_stopped", device=did, missed_in_row=stopped)
        return watched

    def check(self):
        """Audit every watched push whose receipt is overdue, and resend a first attempt once (same nonce, same
        collapse id) unless the request settled or the device stopped being watched. Never raises."""
        now = self._clock()
        due = []
        with self._lock:
            for k, w in list(self._waiting.items()):
                if now - w["t"] >= RECEIPT_KEEP_S:
                    del self._waiting[k]
                elif w["watch"] and not w["checked"] and now - w["t"] >= self.receipt_s:
                    w["checked"] = True
                    due.append((k, w))
        for key, w in due:
            try:
                self._follow_up(key, w, now)
            except Exception:   # noqa: BLE001 -- one push must not stop the others
                pass

    def _follow_up(self, key, w, now):
        rid, did = key
        still = self._missed(did, w["t"], w["attempt"])
        w2 = None
        with self._lock:                # settled or answered since: never resend
            if (self.resend and w["attempt"] == 1 and still and w["open"] and self._waiting.get(key) is w
                    and w["n"].expires_at > now):
                w2 = dict(w, t=now, attempt=2, checked=False)
                self._waiting[key] = w2
        self.log("apns_unconfirmed", id=rid, device=did, attempt=w["attempt"], after_s=self.receipt_s,
                 resent=w2 is not None)
        if w2 is None:
            return
        dev = self.store.get(did)
        n = w["n"]
        ok = dev is not None and self._push_one(dev, rid, self.payload(n, did, w["nonce"], w["category"], w.get("q")),
                                                n.expires_at, n.tag, 2)
        with self._lock:
            if not ok and self._waiting.get(key) is w2:
                del self._waiting[key]
            settled = w2["status"]
        if ok and settled in RESOLVED_TITLES:
            self._cleanup(dev, n, settled)     # it settled while the resend was on its way: take it back

    def _start(self):
        if not self._autostart or self._thread is not None:
            return
        with self._lock:
            if self._thread is not None:
                return
            self._thread = threading.Thread(target=self._loop, daemon=True, name="apns-receipts")
        self._thread.start()

    def _loop(self):
        while True:
            time.sleep(WATCH_TICK_S)
            self.check()

    def waiting(self):
        """(rid, device id) pairs still waiting for a receipt on an open request and not yet given up on (a late
        receipt for one given up on still counts)."""
        with self._lock:
            return [k for k, w in self._waiting.items() if w["open"] and not w["checked"]]


def category_for_buttons(ids, review=False, entry=False, approvable=True):
    """The banner category, by the Mac app's rule (`PendingRequest.bannerButtons`): Deny only when the banner's
    actions have it; Approve only with Deny, never with a review or a value to type."""
    deny = "deny" in ids
    if entry:
        return CATEGORIES["enter_value" if deny else "enter_value_only"]
    if review:
        return CATEGORIES["review" if deny else "review_only"]
    if "approve" in ids and deny and approvable:
        return CATEGORIES["approve_deny"]
    return CATEGORIES["deny" if deny else "none"]
