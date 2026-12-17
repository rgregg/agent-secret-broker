"""APNs: approval prompts to the iOS approver app, with a delivery receipt per device.

The `apns` notify transport sends each prompt to every iPhone the approver registered through the approver API
(`/v1/approver/devices`), straight to Apple's push service: token-based authentication (an ES256 JWT signed with the
team's `.p8` key), HTTP/2, priority 10, `interruption-level: time-sensitive`.

What crosses Apple is what Web Push sends today: the title and the credential names, plus the request id, the risk
level and a receipt nonce. Never the summary, target, details, URL or the shared action token: the app decides
through `/v1/approver/decide` with its own OIDC token, like the Mac app (`carries_token = False`).

Each push carries a fresh 128-bit receipt nonce for that device and request. The app's Notification Service
Extension posts it back (`POST /v1/approver/receipt`, no bearer token), so the broker knows the prompt reached that
iPhone. A push with no receipt after `receipt_s` is audited `apns_unconfirmed` and, once, sent again.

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
WATCH_TICK_S = 5
SEND_TIMEOUT_S = 10
# A device Apple no longer delivers to: drop it (410 is "the token is no longer active").
GONE_REASONS = ("BadDeviceToken", "Unregistered", "DeviceTokenNotForTopic")
# What the extension says the device can do with the alert (PR #122's display-ack vocabulary).
ALERTS = ("shown", "breaks_focus", "silenced", "unknown")
RESOLVED_TITLES = {"approved": "Approved", "denied": "Denied", "expired": "Expired", "failed": "Failed"}

# The banner categories: the Mac app's (PendingRequest.bannerButtons), plus a high-risk Approve/Deny whose Approve
# opens the app for Face ID or the passcode first. The iOS app registers each of these.
CATEGORIES = {
    "approve_deny": "ASB_APPROVE_DENY",
    "approve_deny_confirm": "ASB_APPROVE_DENY_CONFIRM",
    "deny": "ASB_DENY",
    "none": "ASB_NONE",
    "review": "ASB_REVIEW",
    "review_only": "ASB_REVIEW_ONLY",
    "enter_value": "ASB_ENTER_VALUE",
    "enter_value_only": "ASB_ENTER_VALUE_ONLY",
}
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
            except Exception:
                self._close(host)
                if not reused:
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
        except (OSError, ValueError):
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

    def add(self, user, token, environment, name):
        """Register (or refresh) a device -> (device id, created). Raises ValueError on a bad value or too many."""
        token = str(token or "").lower()
        if not TOKEN_RE.fullmatch(token):
            raise ValueError("token")
        if environment not in ENVIRONMENTS:
            raise ValueError("environment")
        name = clean_name(name)
        now = int(self._clock())
        with self._lock:
            data = self._load()
            for d in data["devices"]:
                if d["token"] == token:
                    d.update(user=user, environment=environment, name=name, updated=now)
                    self._save(data)
                    return d["id"], False
            if sum(1 for d in data["devices"] if d.get("user") == user) >= MAX_DEVICES:
                raise ValueError("too_many")
            did = secrets.token_urlsafe(9)
            data["devices"].append({"id": did, "user": user, "token": token, "environment": environment,
                                    "name": name, "created": now, "updated": now, "last_ok": None,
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
        return [{k: d.get(k) for k in ("id", "name", "environment", "created", "last_ok", "last_error",
                                       "last_receipt")}
                for d in self.all() if user is None or d.get("user") == user]

    def record(self, did, **fields):
        """Update `last_ok`, `last_error` or `last_receipt` of a device (no-op if it is gone)."""
        with self._lock:
            data = self._load()
            for d in data["devices"]:
                if d["id"] == did:
                    d.update(fields)
                    self._save(data)
                    return


def store_from_config(cfg):
    base = os.path.dirname(os.path.abspath(cfg.get("audit_log") or "/data/audit.jsonl"))
    return DeviceStore(os.path.join(base, "apns_devices.json"))


# -- the transport ------------------------------------------------------------------------------------------------
class ApnsNotifier:
    """The `apns` notify transport (see the module docstring).

    `send` raises NotifyError only when no registered device accepted the push. The broker attaches itself
    (`attach`) so the transport can audit and pick each prompt's buttons with the Mac app's rules."""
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
        self.category_for = None        # (rid, action ids, risk) -> category id; set by attach
        self._lock = threading.Lock()
        self._waiting = collections.OrderedDict()   # (rid, device id) -> {"nonce", "t", "sent", "attempt", "n"}
        self._confirmed = collections.OrderedDict()  # (rid, device id) -> nonce
        self._sent = collections.OrderedDict()       # rid -> [device ids], until resolved
        self._thread = None

    def attach(self, broker):
        """Called by the broker when this transport becomes one of its notifier's leaves."""
        from . import approver_api
        self._log = broker.log
        self.category_for = lambda rid, ids, risk: approver_api.apns_category(broker, rid, ids, risk)

    def log(self, event, **fields):
        if self._log is not None:
            try:
                self._log(event, **fields)
            except Exception:   # noqa: BLE001 -- auditing never fails a send
                pass

    # -- sending ---------------------------------------------------------------------------------------------
    def category(self, n):
        ids = [a.id for a in n.actions]
        if self.category_for is not None:
            try:
                return self.category_for(n.rid, ids, n.risk)
            except Exception:   # noqa: BLE001 -- a failure here falls back to the policy's buttons
                pass
        return category_for_buttons(ids, n.risk)

    def payload(self, n, device_id, nonce, category):
        body = ", ".join(n.names) if n.names else "Waiting for your approval: open it to read and decide"
        return {"aps": {"alert": {"title": n.title[:120], "body": body[:200]}, "category": category,
                        "interruption-level": "time-sensitive", "mutable-content": 1, "thread-id": "asb",
                        "sound": "default"},
                "asb": {"v": 1, "id": n.rid, "dev": device_id, "rc": nonce,
                        "risk": n.risk if n.risk in notify.RISK_LEVELS else None}}

    def _post(self, device, payload, push_type, priority, expires_at, collapse_id=None):
        """One push -> (HTTP status, Apple's reason or None). Network errors raise ApnsError/OSError."""
        headers = {"authorization": f"bearer {self.provider.get()}", "apns-topic": self.topic,
                   "apns-push-type": push_type, "apns-priority": str(priority),
                   "apns-expiration": str(max(0, int(expires_at or 0)))}
        if collapse_id:
            headers["apns-collapse-id"] = collapse_id[:64]
        body = json.dumps(payload, separators=(",", ":")).encode()
        status, _hdrs, data = self._send(HOSTS[device["environment"]], f"/3/device/{device['token']}", headers, body)
        reason = None
        if status != 200:
            try:
                got = json.loads(data or b"{}").get("reason")
            except (ValueError, AttributeError):
                got = None
            reason = got if isinstance(got, str) and REASON_RE.fullmatch(got) else None
            if status == 403 and reason in ("ExpiredProviderToken", "InvalidProviderToken"):
                self.provider.invalidate()
        return status, reason

    def _push_one(self, device, n, nonce, category, attempt):
        """Send the prompt to one device -> True when Apple accepted it. Failures are audited by status and reason."""
        try:
            status, reason = self._post(device, self.payload(n, device["id"], nonce, category), "alert", 10,
                                        n.expires_at, collapse_id=n.tag)
        except Exception as e:  # noqa: BLE001 -- a network failure is a failed send, never a crash
            self.store.record(device["id"], last_error="network")
            self.log("apns_send_failed", id=n.rid, device=device["id"], status=None, reason=type(e).__name__,
                     attempt=attempt)
            return False
        if status == 200:
            self.store.record(device["id"], last_ok=int(self._clock()), last_error=None)
            return True
        if status == 410 or reason in GONE_REASONS:
            self.store.remove(device["id"])
            self.log("apns_device_unregistered", id=n.rid, device=device["id"], status=status, reason=reason)
            return False
        self.store.record(device["id"], last_error=f"HTTP {status}" + (f" {reason}" if reason else ""))
        self.log("apns_send_failed", id=n.rid, device=device["id"], status=status, reason=reason, attempt=attempt)
        return False

    def send(self, n):
        devices = self.store.all()
        if not devices:
            raise notify.NotifyError("no iPhone is registered for APNs")
        category = self.category(n)
        ok = []
        for d in devices:
            nonce = secrets.token_urlsafe(16)
            if self._push_one(d, n, nonce, category, 1):
                ok.append(d["id"])
                self._expect(n, d["id"], nonce, category)
        if not ok:
            raise notify.NotifyError("no registered iPhone accepted the push")
        with self._lock:
            self._sent[n.rid] = ok
            self._sent.move_to_end(n.rid)
            while len(self._sent) > MAX_OUTSTANDING:
                self._sent.popitem(last=False)
        self._start()

    def _expect(self, n, did, nonce, category):
        with self._lock:
            self._waiting[(n.rid, did)] = {"nonce": nonce, "t": self._clock(), "attempt": 1, "n": n,
                                           "category": category}
            self._waiting.move_to_end((n.rid, did))
            while len(self._waiting) > MAX_OUTSTANDING:
                self._waiting.popitem(last=False)

    def resolved(self, n, status):
        """The request settled: stop waiting for its receipts, and tell each device that got it (a background
        push, so the app removes the stale prompt; it alerts nothing). Best effort, never raises."""
        with self._lock:
            for key in [k for k in self._waiting if k[0] == n.rid]:
                del self._waiting[key]
            dids = self._sent.pop(n.rid, None)
        if not dids or status not in RESOLVED_TITLES:
            return
        for d in self.store.all():
            if d["id"] not in dids:
                continue
            try:
                self._post(d, {"aps": {"content-available": 1},
                               "asb": {"v": 1, "id": n.rid, "tag": n.tag, "resolved": status}},
                           "background", 5, self._clock() + 120)
            except Exception:   # noqa: BLE001
                pass

    # -- receipts and the watchdog ---------------------------------------------------------------------------
    def receipt(self, rid, did, nonce, alert):
        """The extension's receipt -> True when it matches a push (also a repeat of one already counted)."""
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
        self.store.record(did, last_receipt=int(now))
        self.log("apns_delivered", id=rid, device=did, alert=alert, after_ms=after_ms, attempt=attempt)
        return True

    def check(self):
        """Audit (and resend once) every push whose receipt is overdue. Never raises."""
        try:
            now = self._clock()
            with self._lock:
                due = [(k, w) for k, w in self._waiting.items() if now - w["t"] >= self.receipt_s]
            for (rid, did), w in due:
                attempt = w["attempt"]
                again = self.resend and attempt == 1 and w["n"].expires_at > now
                with self._lock:
                    if self._waiting.get((rid, did)) is not w:
                        continue                # a receipt (or the request settling) got there first
                    if again:
                        w.update(t=now, attempt=2)
                    else:
                        del self._waiting[(rid, did)]
                self.log("apns_unconfirmed", id=rid, device=did, attempt=attempt, after_s=self.receipt_s,
                         resent=bool(again))
                if again:
                    dev = self.store.get(did)
                    if dev is None or not self._push_one(dev, w["n"], w["nonce"], w["category"], 2):
                        with self._lock:
                            if self._waiting.get((rid, did)) is w:
                                del self._waiting[(rid, did)]
        except Exception:       # noqa: BLE001
            pass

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
        """(rid, device id) pairs still waiting for a receipt (tests, status)."""
        with self._lock:
            return list(self._waiting)


def category_for_buttons(ids, risk, review=False, entry=False, approvable=True):
    """The banner category, by the Mac app's rule (`PendingRequest.bannerButtons`): Deny only when the banner's
    actions have it; Approve only with Deny, never with a review or a value to type. A high (or unrated) request's
    Approve gets the category that asks for Face ID or the passcode first."""
    deny = "deny" in ids
    if entry:
        return CATEGORIES["enter_value" if deny else "enter_value_only"]
    if review:
        return CATEGORIES["review" if deny else "review_only"]
    if "approve" in ids and deny and approvable:
        return CATEGORIES["approve_deny" if risk in ("low", "medium") else "approve_deny_confirm"]
    return CATEGORIES["deny" if deny else "none"]
