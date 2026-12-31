"""Web Push: deliver an approval alert to a browser with no page open.

The browser registers a service worker and subscribes through its vendor's
push service; the broker keeps the subscription and later sends an encrypted
message (RFC 8291) authorised by its VAPID key (RFC 8292). The message carries
only a title and the secret NAMES: never a URL, request body, value or approval
nonce. Clicking the notification opens the dashboard, where the decision is
made behind SSO as usual.

Subscriptions live in a small JSON file (not in the vault); the VAPID private
key sits next to it. A subscription's endpoint is a URL the broker will POST
to, so it is accepted only for known push-service hosts.
"""
import json
import os
import re
import secrets
import collections
import threading
import time
import urllib.parse

from .notify import (APPROVE_MAX_RISK, RISK_LEVELS, NotifyError, action_ids_for,  # noqa: F401
                     parse_action_policy)

# push services of the major browsers; extend with `webpush.endpoint_hosts`
PUSH_HOSTS = ("fcm.googleapis.com", "push.services.mozilla.com", "push.apple.com",
              "notify.windows.com")
MAX_PER_USER = 20
# outcomes a `resolved` push may carry; anything else is never sent
RESOLVED_STATUSES = ("approved", "denied", "expired", "failed", "released")
RESOLVED_TTL = 120          # a stale "it's settled" is worthless after a couple of minutes
MAX_TRACKED = 500           # notified-and-still-open tags remembered (oldest dropped)
_B64 = re.compile(r"^[A-Za-z0-9_=-]{8,256}$")
RECEIPT_RE = re.compile(r"[A-Za-z0-9_-]{16,64}")   # fullmatch: a per-push receipt nonce
CONFIRM_S = 30              # a push with no receipt within this long is unconfirmed (push_unconfirmed, resent once)
WATCH_TICK_S = 5            # how often the watchdog looks
MAX_RECEIPTS = 1000         # outstanding receipts remembered (oldest dropped)
RECEIPT_KEEP_S = 900        # a late receipt still confirms the device this long after the push
DISARM_AFTER = 3            # prompts in a row with no receipt: stop watching (and resending to) the device


class PushError(Exception):
    def __init__(self, status, message):
        super().__init__(message)
        self.status = status


def _host_ok(host, allowed):
    return any(host == h or host.endswith("." + h) for h in allowed)


# The Urgency header (RFC 8030 5.3): an approval prompt is "high", so the push service and the device deliver it
# at once even on battery saving; a "this was settled" notice is "normal". Web Push has no way to ask for a
# Focus / Do Not Disturb breakthrough: on an iPhone the web app must be allowed in the Focus itself.
URGENCY_PROMPT = "high"
URGENCY_INFO = "normal"


def _send_with_pywebpush(sub, data, key_path, subject, ttl, urgency=URGENCY_PROMPT):
    from pywebpush import WebPushException, webpush   # imported lazily: only when sending
    import requests
    session = requests.Session()
    session.trust_env = False       # never the environment's HTTP(S)_PROXY, .netrc or CA overrides
    try:
        webpush(subscription_info={"endpoint": sub["endpoint"], "keys": sub["keys"]},
                data=data, vapid_private_key=key_path, vapid_claims={"sub": subject},
                ttl=ttl, headers={"Urgency": urgency, "X-Secret-Broker-Egress": "1"}, timeout=10,
                requests_session=session)
    except WebPushException as e:
        resp = getattr(e, "response", None)
        raise PushError(getattr(resp, "status_code", None), "push service refused") from None
    except OSError as e:
        raise PushError(None, "network error") from None


class PushStore:
    def __init__(self, path, vapid_key_path, subject, extra_hosts=(), sender=None):
        self._path = path
        self._vapid_path = vapid_key_path
        self._subject = subject
        self._hosts = tuple(PUSH_HOSTS) + tuple(h.lower() for h in extra_hosts)
        self._send = sender or _send_with_pywebpush
        self._lock = threading.Lock()
        self._public = None
        self.log = None                 # the broker's audit log (Broker sets it): send failures, removals, watchdog
        self.clock = time.time          # the watchdog's clock (tests replace it)
        # receipt nonce -> {"sub", "tag", "rid", "sent", "attempt", "payload", "ttl", "first"}: pushes sent with a
        # receipt and not confirmed yet. In memory only (a restart forgets them).
        self._receipts = collections.OrderedDict()
        self._rlock = threading.Lock()
        self.watchdog_autostart = True  # tests drive check() themselves
        self._watchdog = None

    def _audit(self, event, **fields):
        if self.log is not None:
            try:
                self.log(event, **fields)
            except Exception:   # noqa: BLE001 -- auditing never breaks a send
                pass

    # -- persistence -----------------------------------------------------
    def _load(self):
        try:
            with open(self._path) as f:
                data = json.load(f)
        except FileNotFoundError:
            return {"subs": []}
        return data if isinstance(data, dict) and isinstance(data.get("subs"), list) else {"subs": []}

    def _save(self, data):
        tmp = f"{self._path}.tmp"
        fd = os.open(tmp, os.O_WRONLY | os.O_CREAT | os.O_TRUNC, 0o600)
        with os.fdopen(fd, "w") as f:
            json.dump(data, f, indent=1)
        os.replace(tmp, self._path)

    # -- VAPID key ---------------------------------------------------------
    def public_key(self):
        """The application server key (base64url, uncompressed P-256 point)."""
        if self._public:
            return self._public
        from cryptography.hazmat.primitives.serialization import Encoding, PublicFormat
        from py_vapid import Vapid
        from py_vapid.utils import b64urlencode
        with self._lock:
            if os.path.exists(self._vapid_path):
                v = Vapid.from_file(self._vapid_path)
            else:
                v = Vapid()
                v.generate_keys()
                old = os.umask(0o077)
                try:
                    v.save_key(self._vapid_path)
                finally:
                    os.umask(old)
            raw = v.public_key.public_bytes(Encoding.X962, PublicFormat.UncompressedPoint)
            self._public = b64urlencode(raw)
        return self._public

    # -- subscriptions -----------------------------------------------------
    def check_endpoint(self, endpoint):
        u = urllib.parse.urlsplit(endpoint or "")
        if (u.scheme != "https" or not u.hostname or u.username or u.password
                or u.port not in (None, 443) or len(endpoint) > 1024):
            raise ValueError("not an acceptable push endpoint")
        if not _host_ok(u.hostname.lower(), self._hosts):
            raise ValueError("not a known push service")

    def add(self, user, endpoint, p256dh, auth, agent=""):
        self.check_endpoint(endpoint)
        if not (_B64.match(p256dh or "") and _B64.match(auth or "")):
            raise ValueError("malformed subscription keys")
        with self._lock:
            data = self._load()
            for s in data["subs"]:
                if s["endpoint"] == endpoint:
                    s.update(user=user, keys={"p256dh": p256dh, "auth": auth},
                             agent=agent[:160])
                    self._save(data)
                    return s["id"]
            if sum(1 for s in data["subs"] if s["user"] == user) >= MAX_PER_USER:
                raise ValueError("too many subscribed devices; remove some first")
            sid = secrets.token_urlsafe(9)
            data["subs"].append({"id": sid, "user": user, "endpoint": endpoint,
                                 "keys": {"p256dh": p256dh, "auth": auth},
                                 "agent": agent[:160], "created": int(time.time()),
                                 "last_ok": None, "last_error": None})
            self._save(data)
            return sid

    def remove(self, sid):
        with self._lock:
            data = self._load()
            keep = [s for s in data["subs"] if s["id"] != sid]
            if len(keep) == len(data["subs"]):
                return False
            data["subs"] = keep
            self._save(data)
            return True

    def devices(self):
        """What the UI may show: no endpoint, no keys. `unconfirmed_since`: the device has not confirmed an
        approval prompt pushed since then (see the watchdog); None when its last one was confirmed."""
        return [{k: s.get(k) for k in ("id", "user", "agent", "created", "last_ok", "last_error",
                                        "last_confirmed", "unconfirmed_since")}
                for s in self._load()["subs"]]

    def send_all(self, payload, ttl=300, urgency=URGENCY_PROMPT, receipts=None, only=None, attempt=1):
        """Push `payload` to every subscription (or just the one whose id is `only`) at `urgency`. Returns
        (delivered, errors). Gone subscriptions (404/410) are dropped and audited
        (`webpush_subscription_removed`); any other refusal is audited per subscription (`webpush_send_failed`).
        With `receipts` ({"rid", "tag"}), each subscription's copy carries its own receipt nonce, which its
        service worker posts back (`confirm`); the watchdog (`check`) follows up on the ones that never come."""
        with self._lock:
            subs = self._load()["subs"]
        if only is not None:
            subs = [s for s in subs if s["id"] == only]
        ok, errors, gone, outcome = 0, [], [], {}
        for s in subs:
            body = payload
            nonce = None
            if receipts is not None:
                nonce = secrets.token_urlsafe(18)
                body = {**payload, "receipt": nonce}
            data = json.dumps(body, separators=(",", ":"))
            if nonce is not None:       # before the send: a fast device's receipt may beat its return
                self._expect(nonce, s, receipts, payload, ttl, attempt)
            try:
                self._send(s, data, self._vapid_path, self._subject, ttl, urgency=urgency)
                ok += 1
                outcome[s["id"]] = (int(time.time()), None)
            except BaseException as e:
                if nonce is not None:
                    with self._rlock:
                        self._receipts.pop(nonce, None)
                if not isinstance(e, PushError):
                    raise
                if e.status in (404, 410):
                    gone.append(s["id"])
                    errors.append("subscription expired and was removed")
                    self._audit("webpush_subscription_removed", subscription=s["id"], status=e.status,
                                agent=_short_agent(s.get("agent")))
                else:
                    outcome[s["id"]] = (None, f"HTTP {e.status}" if e.status else str(e)[:80])
                    errors.append(f"push service refused ({e.status or 'network'})")
                    self._audit("webpush_send_failed", subscription=s["id"], status=e.status,
                                error="network" if e.status is None else "refused",
                                agent=_short_agent(s.get("agent")), **({"tag": receipts["tag"]} if receipts else {}))
        if gone or outcome:
            with self._lock:
                data2 = self._load()
                data2["subs"] = [s for s in data2["subs"] if s["id"] not in gone]
                for s in data2["subs"]:
                    if s["id"] in outcome:
                        ok_at, err = outcome[s["id"]]
                        if ok_at:
                            s["last_ok"], s["last_error"] = ok_at, None
                        else:
                            s["last_error"] = err
                self._save(data2)
        return ok, errors

    # -- receipts and the watchdog ----------------------------------------
    def _expect(self, nonce, sub, receipts, payload, ttl, attempt):
        # Only an armed device is watched: one whose receipt reached the broker without a sign-in cookie, which
        # proves the receipt path is open to it whatever its session (see `confirm`). Anything else (an older
        # worker without receipts, a proxy that still asks receipts to sign in) would look like a device that
        # never gets anything, and be pushed twice. Its nonce is still kept, so a receipt is recognised.
        now = self.clock()
        with self._rlock:
            first = receipts.get("first", now)
            self._receipts[nonce] = {"sub": sub["id"], "tag": receipts.get("tag"), "rid": receipts.get("rid"),
                                     "sent": now, "attempt": attempt, "payload": payload, "ttl": ttl,
                                     "first": first, "watch": attempt > 1 or bool(sub.get("receipts")),
                                     "checked": False,
                                     "open": receipts.get("resend", True)}
            while len(self._receipts) > MAX_RECEIPTS:
                self._receipts.popitem(last=False)
            start = self.watchdog_autostart and self._watchdog is None
            if start:
                self._watchdog = threading.Thread(target=self._watch_loop, daemon=True, name="asb-push-watchdog")
        if start:
            self._watchdog.start()

    def _watch_loop(self):
        while True:
            time.sleep(WATCH_TICK_S)
            self.check()

    def confirm(self, nonce, arm=True):
        """A service worker received (or showed) the push carrying `nonce`. True when the nonce was one this
        broker issued and still waited for. The device counts as confirmed from now on, and, with `arm` (the
        receipt came without a sign-in cookie, so the path is open without one), is watched from then on."""
        if not isinstance(nonce, str) or not RECEIPT_RE.fullmatch(nonce):
            return False
        with self._rlock:
            r = self._receipts.pop(nonce, None)
            if r is not None:       # a resend of the same push is answered too
                for k in [k for k, v in self._receipts.items() if v["sub"] == r["sub"] and v["tag"] == r["tag"]]:
                    del self._receipts[k]
        if r is None:
            return False
        sid = r["sub"]
        with self._lock:
            data = self._load()
            was = None
            for s in data["subs"]:
                if s["id"] == sid:
                    was = s.get("unconfirmed_since")
                    s.update(last_confirmed=int(self.clock()), unconfirmed_since=None, missed_in_row=0)
                    if arm:
                        s["receipts"] = True
                    break
            else:
                return False
            self._save(data)
        if was:
            self._audit("push_confirmed", subscription=sid, unconfirmed_since=was, tag=r["tag"])
        return True

    def forget(self, tag):
        """The request settled: its pushes are not sent again, but a missing receipt still counts against the
        device (it may have been decided elsewhere because this device never showed it)."""
        with self._rlock:
            for v in self._receipts.values():
                if v["tag"] == tag:
                    v["open"] = False
                    v["payload"] = None     # never sent again: do not keep its action token

    def check(self):
        """The watchdog: every watched push still unconfirmed CONFIRM_S after it was sent is audited
        `push_unconfirmed` and the device is marked `unconfirmed_since` the first push it missed; the first
        attempt is sent again once, to that device only, unless the request has settled. A receipt that
        arrives later (up to RECEIPT_KEEP_S) still confirms the device. A device that misses DISARM_AFTER
        prompts in a row is no longer watched (`push_watch_stopped`; its next cookie-less receipt arms it
        again), so a receipt path that closed cannot make every prompt arrive twice. Never raises."""
        now = self.clock()
        due = []
        with self._rlock:
            for k, v in list(self._receipts.items()):
                if now - v["sent"] >= RECEIPT_KEEP_S:
                    del self._receipts[k]
                elif v["watch"] and not v["checked"] and now - v["sent"] >= CONFIRM_S:
                    v["checked"] = True
                    due.append((k, dict(v)))
                    v["payload"] = None     # only a late receipt can matter now: drop the action token
        for k, r in due:
            try:
                still_watched = self._mark_unconfirmed(r["sub"], r["first"], r["attempt"])
                with self._rlock:       # settled or answered since the snapshot: never resend
                    live = self._receipts.get(k)
                    resend = (r["attempt"] == 1 and still_watched and r["payload"] is not None
                              and live is not None and live["open"])
                self._audit("push_unconfirmed", subscription=r["sub"], tag=r["tag"], attempt=r["attempt"],
                            after_s=CONFIRM_S, resent=resend, **({"id": r["rid"]} if r["rid"] else {}))
                if resend:
                    self.send_all(r["payload"], ttl=r["ttl"], only=r["sub"], attempt=2,
                                  receipts={"rid": r["rid"], "tag": r["tag"], "first": r["first"]})
            except Exception:   # noqa: BLE001 -- one push must not stop the others
                pass

    def _mark_unconfirmed(self, sid, since, attempt):
        """Marks the device unconfirmed since `since`; a first attempt also counts a prompt missed in a row.
        Returns whether the device is still watched."""
        stopped = None
        with self._lock:
            data = self._load()
            for s in data["subs"]:
                if s["id"] != sid:
                    continue
                if not s.get("unconfirmed_since"):
                    s["unconfirmed_since"] = int(since)
                if attempt == 1:
                    s["missed_in_row"] = int(s.get("missed_in_row") or 0) + 1
                    if s.get("receipts") and s["missed_in_row"] >= DISARM_AFTER:
                        s["receipts"] = False
                        stopped = s["missed_in_row"]
                self._save(data)
                watched = bool(s.get("receipts"))
                break
            else:
                return False
        if stopped:
            self._audit("push_watch_stopped", subscription=sid, missed_in_row=stopped)
        return watched


def _short_agent(agent):
    return str(agent or "")[:60]


def parse_actions(wp):
    """Validate `webpush.actions` -> {"approve_max_risk": str, "deny": bool}.
    This block is the webpush-specific override of the global `notify_actions`
    policy (kept for backward compatibility). Raises ValueError naming the field."""
    return parse_action_policy((wp or {}).get("actions"), "webpush.actions")


class WebPushNotifier:
    """Notify transport. Deliberately ignores the message text and the link: the title and body are the approval
    prompt's facts (design v2: "{credential} · {Risk} risk", then "{short description} From {machine}."), which never
    carry a URL, fingerprint, token or script body; the payload is end-to-end encrypted to the browser (RFC 8291).
    It renders both action buttons; which ones a request gets is decided by the
    central policy (or this transport's `actions` override) and arrives in
    `n.actions` together with the request id and single-use token."""
    type_name = "webpush"

    supports_actions = ("deny", "grant", "approve")

    def __init__(self, store, actions=None):
        self.store = store
        self.action_policy = actions        # None: use the global notify_actions policy
        # tag -> names text of requests this transport has pushed and not yet resolved;
        # a request that was never pushed (held by presence, settled while queued, not
        # delivered) has no entry, so `resolved` sends it nothing.
        self._open = collections.OrderedDict()
        self._open_lock = threading.Lock()
        self.actions = actions or parse_actions(None)

    def actions_for(self, risk):
        """Buttons for a request of this risk level (unknown risk counts as high)."""
        return action_ids_for(self.actions, risk, self.supports_actions)

    def send(self, n):
        # a request that names no credential (a root command, a policy proposal) is not "a secret": say what it needs
        body = ", ".join(n.names) if n.names else "Waiting for your approval: open it to read and decide"
        names = body        # the settled notice says only this ("Approved: komodo")
        if not self.store.devices():
            raise NotifyError("no browser is subscribed for push notifications")
        title = n.title
        if getattr(n, "short", "") and getattr(n, "prompt", True):     # design v2: credential · risk / what · machine
            from . import prompt as prompt_mod
            f = {"credential": n.credential, "risk": n.risk, "short": n.short, "machine": n.machine, "ai": n.ai}
            title, body = prompt_mod.push_title(f), prompt_mod.push_body(f)
        payload = {"title": title, "body": body[:200], "tag": n.tag}
        if getattr(n, "entry", False):
            payload["entry"] = True     # the value is typed on the approval page: "Open to enter value" leads
        if n.actions and n.action_token and n.rid:
            acts = [a.id for a in n.actions]
            if "grant" in acts and "approve" not in acts:
                # a service worker before 17 knows no "grant" and would show no main button: it gets Approve (once),
                # which the token allows wherever it allows the grant (Broker._push); 17 and later show one of them
                acts.append("approve")
            payload.update(actions=acts, rid=n.rid, token=n.action_token)
            if any(a.id == "grant" for a in n.actions) and getattr(n, "grant_label", ""):
                payload["grant_label"] = n.grant_label[:24]
        # only an approval prompt carries a receipt (and so may be followed up and resent); a notice never does
        prompt = getattr(n, "prompt", True)
        # the push service keeps a prompt until the request expires (a remote command waits 15 minutes), never less
        # than the old fixed 5 minutes and at most an hour
        left = (getattr(n, "expires_at", 0) or 0) - time.time()
        ttl = max(300, min(3600, int(left))) if prompt else 300
        ok, errors = self.store.send_all(payload, ttl=ttl, receipts={"rid": n.rid, "tag": n.tag} if prompt else None)
        if not ok:
            raise NotifyError("; ".join(errors[:3]) or "push delivery failed")
        if n.tag:
            with self._open_lock:
                self._open[n.tag] = names[:120]
                self._open.move_to_end(n.tag)
                while len(self._open) > MAX_TRACKED:
                    self._open.popitem(last=False)

    def resolved(self, n, status):
        """Best effort: tell every subscribed device the request is settled so the
        service worker can replace and close the notification. Names only; no
        id, host, token or action. Nothing is sent for a request this transport
        never delivered. The caller runs this off the settle path; failures are
        swallowed (class name only) and never change the request outcome."""
        if status not in RESOLVED_STATUSES or not n.tag:
            return
        with self._open_lock:
            name = self._open.pop(n.tag, None)
        self.store.forget(n.tag)
        if name is None:
            return
        try:
            self.store.send_all({"type": "resolved", "tag": n.tag, "status": status,
                                 "name": name}, ttl=RESOLVED_TTL, urgency=URGENCY_INFO)
        except Exception:       # noqa: BLE001 -- best effort, never raises
            pass


def store_from_config(cfg):
    wp = cfg.get("webpush") or {}
    base = os.path.dirname(os.path.abspath(cfg.get("audit_log") or "/data/audit.jsonl"))
    return PushStore(wp.get("subscriptions_file") or os.path.join(base, "webpush.json"),
                     wp.get("vapid_key_file") or os.path.join(base, "vapid.pem"),
                     wp.get("subject") or cfg.get("approve_base_url") or "mailto:admin@example.invalid",
                     extra_hosts=wp.get("endpoint_hosts") or ())
