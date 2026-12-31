"""Notification pipeline and transports.

The broker builds ONE `Notification` per request (see `make_notification`):
what is said, which action buttons exist and the single-use action token.
Transports only decide how to deliver it. A transport only *delivers the link*
to the approval page unless it can render action buttons; approval itself
otherwise happens on that page (behind SSO). Contract:

    send(n: Notification) -> None      raise NotifyError if not delivered
    resolved(n, status)    -> None     optional, best effort: the request was
                                       approved/denied/expired/failed (same
                                       Notification that was sent)
    supports_actions = ("approve", "deny")   optional class attribute: which
                                       action ids the transport can render
                                       (default: none)
    action_policy = {...}              optional per-transport override of the
                                       action policy (default: global policy)

Deprecated: the old `send(title, message, url, tag, names=None, context=None)`
/ `resolved(tag, status)` signature still works through `adapt()`, which
detects it once when the transport is registered.

Configure one or more under `notify` in the broker config; with several, a
request is delivered if at least one transport succeeds.
"""
import collections
import dataclasses
import inspect
import json
import re
import secrets
import threading
import time
import urllib.error
import urllib.request

from . import destguard


class NotifyError(Exception):
    pass


RISK_LEVELS = ("low", "medium", "high")
APPROVE_MAX_RISK = ("none",) + RISK_LEVELS
ACTION_LABELS = {"deny": "Deny", "grant": "Allow", "approve": "Approve"}      # the wire order (banner_actions)
SHOWN_ORDER = ("grant", "approve", "deny")      # the order a transport shows them in (quickprompt)
# "grant": the timed "Allow for N min" button (its label carries the minutes: Notification.grant_label). It takes
# Approve's place where a quick timed approval is offered (quickprompt): one main button, then Deny, then the link
# ("More options", or "Open to enter value" for a value typed on the page). The policy's approve_max_risk bounds both.
DEFAULT_POLICY = {"approve_max_risk": "high", "deny": True}


@dataclasses.dataclass(frozen=True)
class Action:
    id: str
    label: str


@dataclasses.dataclass
class Notification:
    rid: str
    tag: str
    title: str
    text: str                       # the full message
    names: list
    risk: object                    # "low"|"medium"|"high" or None
    url: str
    source: str
    summary: object                 # advisory, unverified; or None
    expires_at: float
    actions: list = dataclasses.field(default_factory=list)       # [Action], display order
    action_token: object = None     # opaque; None when no action is offered
    # per-transport action lists (id(transport) -> [Action]); see for_transport()
    transport_actions: dict = dataclasses.field(default_factory=dict, repr=False, compare=False)
    # an approval prompt (someone is waiting on a decision); False for a notice such as YOLO mode's, which
    # web push then sends without a receipt code, so the delivery watchdog never follows it up or resends it
    prompt: bool = True
    # the four facts of the approval prompt (prompt.facts); empty for a notice
    credential: str = ""
    machine: str = ""
    short: str = ""
    description: str = ""
    ai: bool = False
    default_minutes: int = 0
    grant_label: str = ""           # "Allow for 30 min" when the grant action is offered
    entry: bool = False             # the value is typed on the approval page: its link reads "Open to enter value"

    def for_transport(self, transport):
        """The notification as `transport` should see it: only the actions it can carry."""
        acts = self.transport_actions.get(id(transport))
        if acts is None:
            return self
        return dataclasses.replace(self, actions=list(acts),
                                   action_token=self.action_token if acts else None)


def parse_action_policy(raw, field):
    """Validate an action policy object -> {"approve_max_risk": str, "deny": bool}.
    None means defaults. Raises ValueError naming `field`."""
    if raw is None:
        raw = {}
    if not isinstance(raw, dict):
        raise ValueError(f"{field} must be an object")
    for k in raw:
        if k not in ("approve_max_risk", "deny"):
            raise ValueError(f"{field}.{k} is not a known option")
    mx = raw.get("approve_max_risk", "high")
    if mx not in APPROVE_MAX_RISK:
        raise ValueError(f"{field}.approve_max_risk must be one of {', '.join(APPROVE_MAX_RISK)}")
    deny = raw.get("deny", True)
    if not isinstance(deny, bool):
        raise ValueError(f"{field}.deny must be true or false")
    return {"approve_max_risk": mx, "deny": deny}


def action_ids_for(policy, risk, supported):
    """Action ids (Deny first, then Approve) the policy allows for this risk
    level, limited to what the transport supports. Unknown risk counts as high."""
    out = []
    if policy["deny"] and "deny" in supported:
        out.append("deny")
    mx = policy["approve_max_risk"]
    lvl = risk if risk in RISK_LEVELS else "high"
    if mx != "none" and RISK_LEVELS.index(lvl) <= RISK_LEVELS.index(mx) and "approve" in supported:
        out.append("approve")
    return out


def shown(actions):
    """`actions` in the order a transport shows them: the main button, then Deny (quickprompt)."""
    return sorted(actions, key=lambda a: SHOWN_ORDER.index(a.id) if a.id in SHOWN_ORDER else len(SHOWN_ORDER))


def link_label(n):
    """The link button of a notification: "Open to enter value" for a value typed on the page, else "More options"."""
    from . import quickprompt
    return quickprompt.ENTER if getattr(n, "entry", False) else quickprompt.MORE


def leaves(transport):
    """The individual transports behind a (possibly fan-out) notifier."""
    inner = getattr(transport, "transports", None)
    if isinstance(inner, list):
        for t in inner:
            yield from leaves(t)
    else:
        yield transport


def make_notification(*, rid, tag, title, text, names, risk, url, source, summary,
                      expires_at, transport, default_policy=None, facts=None, grant_minutes=None,
                      approvable=True, entry=False):
    """Build the Notification for a request, in one place, applying the action
    policy per transport: policy = the transport's own `action_policy` if set,
    else `default_policy` (the global `notify_actions`), else the defaults. A
    token is created only if at least one transport will carry actions.

    The buttons are the quick prompt's (quickprompt): `approvable` False (a kind a notification may not approve,
    quickprompt.token_may_approve) drops Approve everywhere and keeps Deny; `grant_minutes` puts "Allow for N min" in
    Approve's place on a transport that can show it; `entry` makes the link "Open to enter value"."""
    per = {}
    for leaf in leaves(transport):
        pol = getattr(leaf, "action_policy", None) or default_policy or DEFAULT_POLICY
        sup = tuple(getattr(leaf, "supports_actions", ()) or ())
        ids = action_ids_for(pol, risk, sup)
        if not approvable or entry:
            ids = [i for i in ids if i != "approve"]
        if grant_minutes and "grant" in sup and "approve" in ids:    # never past the policy's approve_max_risk
            ids = ["grant" if i == "approve" else i for i in ids]
        per[id(leaf)] = [Action(i, ACTION_LABELS[i]) for i in ids]
    # the shared token (and so what it may decide) covers only transports that carry it; a leaf
    # with `carries_token = False` (the approver app) keeps its own entry in `per` only
    carriers = [per[id(leaf)] for leaf in leaves(transport) if getattr(leaf, "carries_token", True)]
    union = [Action(i, ACTION_LABELS[i]) for i in ACTION_LABELS
             if any(a.id == i for acts in carriers for a in acts)]
    f = facts or {}
    return Notification(
        rid=rid, tag=tag, title=title, text=text, names=list(names), risk=risk, url=url,
        source=source, summary=summary, expires_at=expires_at, actions=union,
        action_token=secrets.token_urlsafe(16) if union else None,   # 128 bits
        transport_actions=per, credential=f.get("credential", ""), machine=f.get("machine", ""),
        short=f.get("short", ""), description=f.get("description", ""), ai=bool(f.get("ai")),
        default_minutes=f.get("default_minutes") or 0, entry=bool(entry),
        grant_label=_grant_label(grant_minutes) if grant_minutes else "")


def _grant_label(minutes):
    from . import quickprompt
    return quickprompt.grant_label(minutes)


class LegacyAdapter:
    """DEPRECATED path: wraps a transport written against
    send(title, message, url, tag, names=None, context=None) and
    resolved(tag, status). `context` is {"rid", "risk", "action_token"}."""

    def __init__(self, wrapped, takes_names, takes_context):
        self.wrapped = wrapped
        self._names = takes_names
        self._ctx = takes_context
        # a legacy transport that took `context` rendered buttons itself
        self.supports_actions = tuple(getattr(wrapped, "supports_actions",
                                              ("deny", "approve") if takes_context else ()))
        self.action_policy = getattr(wrapped, "action_policy", None)

    def __getattr__(self, name):
        return getattr(self.wrapped, name)

    def send(self, n):
        kw = {}
        if self._names:
            kw["names"] = list(n.names)
        if self._ctx:
            kw["context"] = {"rid": n.rid, "risk": n.risk, "action_token": n.action_token}
        return self.wrapped.send(n.title, n.text, n.url, n.tag, **kw)

    def resolved(self, n, status):
        fn = getattr(self.wrapped, "resolved", None)
        if fn:
            fn(n.tag, status)


def adapt(transport):
    """Return a transport speaking the Notification contract. Signature
    inspection happens here, once, at registration. A `send` with four or more
    required positional parameters is the deprecated legacy form."""
    if isinstance(transport, LegacyAdapter):
        return transport
    try:
        params = inspect.signature(transport.send).parameters
    except (TypeError, ValueError, AttributeError):
        return transport
    required = [p for p in params.values()
                if p.kind in (p.POSITIONAL_ONLY, p.POSITIONAL_OR_KEYWORD) and p.default is p.empty]
    if len(required) < 4:
        return transport
    var_kw = any(p.kind is p.VAR_KEYWORD for p in params.values())
    return LegacyAdapter(transport, "names" in params or var_kw, "context" in params or var_kw)


HOOK_KEY_MIN = 32
_ID_RE = re.compile(r"^[A-Za-z0-9_-]{1,64}$")       # url-safe: needs no escaping anywhere
DEVICE_RE = re.compile(r"^[A-Za-z0-9_.:-]{1,64}$")


def parse_ha_hook(raw, read_secret):
    """Validate `ha_hook` -> {"key": str, "allowed_devices": [str]} or None when
    not configured. Raises ValueError naming the field."""
    if raw is None:
        return None
    if not isinstance(raw, dict):
        raise ValueError("ha_hook must be an object")
    for k in raw:
        if k not in ("key", "key_file", "allowed_devices"):
            raise ValueError(f"ha_hook.{k} is not a known option")
    if ("key" in raw) == ("key_file" in raw):
        raise ValueError("ha_hook needs exactly one of key_file or key")
    if "key_file" in raw:
        if not isinstance(raw["key_file"], str) or not raw["key_file"]:
            raise ValueError("ha_hook.key_file must be a path")
        try:
            key = read_secret(raw["key_file"])
        except OSError:
            raise ValueError("ha_hook.key_file is missing or unreadable") from None
        field = "ha_hook.key_file"
    else:
        key, field = raw["key"], "ha_hook.key"
    if not isinstance(key, str) or len(key) < HOOK_KEY_MIN:
        raise ValueError(f"{field}: the hook key must be at least {HOOK_KEY_MIN} characters")
    devs = raw.get("allowed_devices", [])
    if (not isinstance(devs, list)
            or not all(isinstance(d, str) and DEVICE_RE.match(d) for d in devs)):
        raise ValueError("ha_hook.allowed_devices must be a list of strings "
                         "(1-64 chars of A-Za-z0-9_.:-)")
    return {"key": key, "allowed_devices": list(devs)}


TRANSPORT_TYPE_ATTR = "type_name"        # a transport's config `type`; see transport_type()


def transport_type(transport):
    """The config `type` of a transport ("ticker", "telegram", "webpush"), or None."""
    return getattr(getattr(transport, "wrapped", transport), TRANSPORT_TYPE_ATTR, None)


def _deliver(transports, n, on_undelivered=None):
    """Send `n` to each transport. NotifyError (with `.failures`) if none succeeded. A transport with
    `counts_as_delivery = False` (the approver app) still receives it; when it is the only one that
    succeeded while real transports failed, `on_undelivered(n, failures)` is called (never raises).
    `failures` is [(transport type or class name, exception class name)]: never error text."""
    errors, failures, ok, real, real_ok = [], [], 0, 0, 0
    for t in transports:
        counts = getattr(t, "counts_as_delivery", True)
        real += counts
        try:
            t.send(n.for_transport(t))
            ok += 1
            real_ok += counts
        except (NotifyError, OSError) as e:
            cls = type(getattr(t, "wrapped", t)).__name__
            errors.append(f"{cls}: {type(e).__name__}")
            failures.append((transport_type(t) or cls, type(e).__name__))
    if not ok:
        err = NotifyError("; ".join(errors) or "no transports configured")
        err.failures = failures
        raise err
    if real and not real_ok and on_undelivered is not None:
        try:
            on_undelivered(n, failures)
        except Exception:   # noqa: BLE001
            pass


def send_to(transports, n, on_undelivered=None):
    """Deliver `n` to just these (leaf) transports, with MultiNotifier's rule:
    NotifyError if none of them succeeded."""
    _deliver(transports, n, on_undelivered)


class TickerNotifier:
    """ticker.notify. With `actions_enabled` (the broker has an `ha_hook`) it
    can render the quick prompt's buttons ("Allow for N min" or Approve, then Deny) whose action id is
    `ASB|<grant|approve|deny>|<rid>|<token>`, then a "More options" link (`URI`) to the approval page;
    without a hook it supports no actions."""
    type_name = "ticker"

    def __init__(self, ha_url, ha_token, category="general", timeout=15, actions_enabled=False):
        self.supports_actions = ("grant", "approve", "deny") if actions_enabled else ()
        self._url = ha_url.rstrip("/")
        self._token = ha_token
        self._category = category
        self._timeout = timeout

    def _call(self, path, body=None):
        req = urllib.request.Request(
            f"{self._url}{path}",
            data=json.dumps(body).encode() if body is not None else None,
            headers={"Authorization": f"Bearer {self._token}", "Content-Type": "application/json"},
        )
        with destguard.operator_urlopen(req, timeout=self._timeout) as r:
            return json.load(r)

    def action_list(self, n):
        """Companion-app actions for this notification in the quick prompt's order, or [].
        Ids are `ASB|<decision>|<rid>|<token>`; rid and token are url-safe, and
        anything else (never expected) drops the buttons rather than risk a
        malformed id. The link (`URI`, "More options" or "Open to enter value") comes last, and first for a value
        typed on the page, whose decision buttons are Deny at most."""
        if not self.supports_actions:
            return []
        out = []
        if n.actions and n.action_token and _ID_RE.match(n.rid or "") and _ID_RE.match(n.action_token):
            out = [{"action": f"ASB|{a.id}|{n.rid}|{n.action_token}",
                    "title": (n.grant_label or a.label) if a.id == "grant" else a.label}
                   for a in shown(n.actions) if a.id in self.supports_actions]
        if (out or n.entry) and n.url:
            link = {"action": "URI", "title": link_label(n), "uri": n.url}
            out = [link] + out if n.entry else out + [link]
        return out

    def send(self, n):
        """Send the push and confirm Ticker actually delivered it to a device.

        ticker.notify returns 200 even when the category is `never` for every
        subscriber, so check the sensor's newest notification afterwards.
        """
        body = {
            "category": self._category,
            "title": n.title,
            "message": n.text,
            "data": {"url": n.url, "clickAction": n.url, "tag": n.tag},
        }
        acts = self.action_list(n)
        if acts:
            # Custom buttons go in data.actions. Ticker's top-level `actions` is
            # only a switch (category_default|none); a list there is rejected.
            body["data"]["actions"] = acts
        self._call("/api/services/ticker/notify", body)
        time.sleep(1.5)
        state = self._call(f"/api/states/sensor.ticker_{self._category}")
        notes = state.get("attributes", {}).get("notifications") or []
        if not notes or not notes[-1].get("delivered"):
            raise NotifyError("ticker accepted the notification but delivered it to no device")


MAX_CALLBACK_BYTES = 64                 # Telegram's limit on callback_data
MAX_SETTLED = 256                       # settled rid -> message id kept, so a late tap says "Already decided"
_TG_CHAT_RE = re.compile(r"-?[0-9]{1,20}")
_TG_ID_RE = re.compile(r"[A-Za-z0-9_-]{1,64}")


def tap_text(status, decision):
    """The fixed toast shown after a tap. Never carries request details."""
    if status == 200:
        return {"approve": "Approved", "grant": "Allowed"}.get(decision, "Denied")
    return "Already decided" if status == 410 else "Not allowed"


def poll_error_label(exc):
    """A fixed label for a failed Telegram call (never its text, which may echo the API)."""
    st = getattr(exc, "status", None)
    if st is None:
        return "network"
    return {401: "unauthorized", 409: "conflict"}.get(st, "http")


class TelegramNotifier:
    """Telegram bot: the card text, a URL button to the approval page and, when
    `allowed_users` is set, Deny/Approve callback buttons.

    A tap arrives through `poll_once` (long-poll `getUpdates`; nothing listens
    for Telegram) and is passed to the broker only if it comes from a listed
    user, in the configured chat, on a message this transport sent for that
    request; the broker then decides it through channel `telegram`, which needs
    the request's single-use action token. Error text never includes the bot
    token (it is part of the API URL).
    """
    type_name = "telegram"

    def __init__(self, bot_token, chat_id, api_base="https://api.telegram.org", timeout=15,
                 allowed_users=()):
        self._base = f"{api_base.rstrip('/')}/bot{bot_token}"
        self._chat = str(chat_id)
        self._timeout = timeout
        self._lock = threading.Lock()
        self._msg_ids = {}
        self._texts = {}
        self._by_rid = {}               # rid -> (message id, action ids rendered), while the request is open
        self._settled = collections.OrderedDict()   # rid -> message id, after resolved(); bounded
        self.allowed_users = tuple(allowed_users)
        self.supports_actions = ("grant", "approve", "deny") if self.allowed_users else ()
        self._offset = None
        self._stop = threading.Event()
        self._sleep = self._stop.wait   # injectable (tests)

    @property
    def actions_enabled(self):
        return bool(self.allowed_users)

    def _call(self, method, body, timeout=None):
        req = urllib.request.Request(
            f"{self._base}/{method}", data=json.dumps(body).encode(),
            headers={"Content-Type": "application/json"})
        try:
            with destguard.operator_urlopen(req, timeout=timeout or self._timeout) as r:
                out = json.load(r)
        except urllib.error.HTTPError as e:
            err = NotifyError(f"telegram {method} failed: HTTP {e.code}")
            err.status = e.code
            raise err from None
        except (urllib.error.URLError, OSError, ValueError):
            err = NotifyError(f"telegram {method} failed: network error")
            err.status = None
            raise err from None
        if not out.get("ok"):
            err = NotifyError(f"telegram {method} failed: not ok")
            err.status = 0
            raise err
        return out["result"]

    def _buttons(self, n):
        """The quick prompt's decision buttons ("Allow for N min" or Approve, then Deny) as one row, or []."""
        if not (self.actions_enabled and n.action_token and n.actions):
            return []
        row = [{"text": (n.grant_label or a.label) if a.id == "grant" else a.label,
                "callback_data": f"ASB|{a.id}|{n.rid}|{n.action_token}"}
               for a in shown(n.actions) if a.id in self.supports_actions]
        if any(len(b["callback_data"].encode()) > MAX_CALLBACK_BYTES for b in row):
            return []                   # cannot carry it: link only
        return row

    def send(self, n):
        text = f"{n.title}\n\n{n.text}"
        row = self._buttons(n)
        if n.entry:                     # the value is typed on the page: that link leads, then Deny
            kb = [[{"text": link_label(n), "url": n.url}] + row]
        else:
            kb = ([row] if row else []) + [[{"text": link_label(n), "url": n.url}]]
        res = self._call("sendMessage", {
            "chat_id": self._chat, "text": text, "disable_web_page_preview": True,
            "reply_markup": {"inline_keyboard": kb}})
        with self._lock:
            self._msg_ids[n.tag], self._texts[n.tag] = res["message_id"], text
            if row:
                self._by_rid[n.rid] = (res["message_id"],
                                       frozenset(b["callback_data"].split("|")[1] for b in row))

    def resolved(self, n, status):
        with self._lock:
            mid, text = self._msg_ids.pop(n.tag, None), self._texts.pop(n.tag, "")
            open_ = self._by_rid.pop(n.rid, None)
            if open_ is not None:
                self._settled[n.rid] = open_[0]
                while len(self._settled) > MAX_SETTLED:
                    self._settled.popitem(last=False)
        if mid is None:
            return
        self._call("editMessageText", {"chat_id": self._chat, "message_id": mid,
                                       "text": f"{text}\n\n-> {status.upper()}"})

    # -- taps -------------------------------------------------------------
    def _parse(self, cq):
        """callback_query -> tap dict. Checks shape, sender, chat and message; the token
        is checked by the broker. Nothing from a refused tap is kept but the sender id."""
        frm = cq.get("from") if isinstance(cq.get("from"), dict) else {}
        user = frm.get("id") if isinstance(frm.get("id"), int) and not isinstance(frm.get("id"), bool) else None
        tap = {"rid": None, "decision": None, "token": None, "user": user, "refused": None}
        data, msg = cq.get("data"), cq.get("message")
        parts = (data.split("|") if isinstance(data, str) and len(data.encode()) <= MAX_CALLBACK_BYTES
                 else None)
        if (parts is None or len(parts) != 4 or parts[0] != "ASB" or parts[1] not in ("grant", "approve", "deny")
                or not _TG_ID_RE.fullmatch(parts[2]) or not _TG_ID_RE.fullmatch(parts[3])
                or not isinstance(msg, dict) or not isinstance(msg.get("chat"), dict)):
            tap["refused"] = "malformed"
        elif user is None or user not in self.allowed_users:
            tap["refused"] = "user"
        elif str(msg["chat"].get("id")) != self._chat:
            tap["refused"] = "chat"
        else:
            with self._lock:
                mid, shown = self._by_rid.get(parts[2], (None, frozenset()))
                settled = self._settled.get(parts[2])
            if mid is None and settled is not None and msg.get("message_id") == settled:
                tap["refused"] = "settled"      # our message, already decided: not a forgery
            elif mid is None or msg.get("message_id") != mid:
                tap["refused"] = "message"
            elif parts[1] not in shown:
                # the shared token may allow an action another transport offered; only what this
                # message shows can be decided from it
                tap["refused"] = "action"
            else:
                tap.update(rid=parts[2], decision=parts[1], token=parts[3])
        return tap

    def poll_once(self, on_tap, timeout=30):
        """One getUpdates call; every callback query is checked, handed to `on_tap` and
        answered. Returns how many callback queries were handled."""
        body = {"timeout": timeout, "allowed_updates": ["callback_query"]}
        if self._offset is not None:
            body["offset"] = self._offset
        updates = self._call("getUpdates", body, timeout=timeout + 10)
        handled = 0
        for up in updates if isinstance(updates, list) else ():
            if not isinstance(up, dict) or not isinstance(up.get("update_id"), int):
                continue
            self._offset = max(self._offset or 0, up["update_id"] + 1)
            cq = up.get("callback_query")
            if not isinstance(cq, dict):
                continue
            handled += 1
            tap = self._parse(cq)
            status = on_tap(tap)
            if isinstance(cq.get("id"), str):
                try:
                    self._call("answerCallbackQuery", {"callback_query_id": cq["id"],
                                                       "text": tap_text(status, tap["decision"])})
                except NotifyError:
                    pass                # the decision stands; the toast is cosmetic
        return handled

    def start_polling(self, on_tap, log, timeout=30):
        """Run poll_once in a daemon thread until stop_polling(). Errors are logged by
        fixed label (a run of 409s once) and backed off 1, 2, 4 ... 60 s."""
        def run():
            delay, last = 1, None
            while not self._stop.is_set():
                try:
                    self.poll_once(on_tap, timeout=timeout)
                    delay, last = 1, None
                except NotifyError as e:
                    label = poll_error_label(e)
                    if not (label == "conflict" and last == "conflict"):
                        log(label)
                    last = label
                    self._sleep(delay)
                    delay = min(delay * 2, 60)
                except Exception:       # noqa: BLE001 -- never let the poller die
                    log("internal")
                    self._sleep(delay)
                    delay = min(delay * 2, 60)
        th = threading.Thread(target=run, daemon=True, name="telegram-poll")
        th.start()
        return th

    def stop_polling(self):
        self._stop.set()


class MultiNotifier:
    """Fan out to several transports; delivered if at least one succeeds."""

    def __init__(self, notifiers):
        self.transports = [adapt(t) for t in notifiers]
        self.on_undelivered = None      # see _deliver: only a non-counting leaf got it

    def send(self, n):
        _deliver(self.transports, n, self.on_undelivered)

    def resolved(self, n, status):
        for t in self.transports:
            fn = getattr(t, "resolved", None)
            if fn:
                try:
                    fn(n, status)
                except Exception:
                    pass


def build(cfg, read_secret, push_store=None, apns_store=None):
    """Build the notifier from config. `read_secret(path)` returns file text.

    New style:  "notify": [{"type": "ticker", ...}, {"type": "telegram", ...}]
    Legacy:     top-level ha_url / ha_token_file / category (single ticker).
    """
    specs = cfg.get("notify")
    if specs is None:
        specs = [{"type": "ticker", "ha_url": cfg["ha_url"], "ha_token_file": cfg["ha_token_file"],
                  "category": cfg.get("category", "general")}]
    out = []
    for i, sp in enumerate(specs):
        kind = sp.get("type")
        override = (parse_action_policy(sp["actions"], f"notify[{i}].actions")
                    if sp.get("actions") is not None else None)
        if kind == "ticker":
            out.append(TickerNotifier(sp["ha_url"], read_secret(sp["ha_token_file"]),
                                      sp.get("category", "general"),
                                      actions_enabled=cfg.get("ha_hook") is not None))
        elif kind == "telegram":
            users = sp.get("allowed_users", [])
            if not (isinstance(users, list) and len(users) <= 20 and all(
                    isinstance(u, int) and not isinstance(u, bool) and u > 0 for u in users)):
                raise ValueError(f"notify[{i}].allowed_users must be a list of Telegram user ids")
            chat = sp.get("chat_id")
            if users and not ((isinstance(chat, int) and not isinstance(chat, bool))
                              or (isinstance(chat, str) and _TG_CHAT_RE.fullmatch(chat))):
                # a tap reports the numeric chat id; an @name would never match
                raise ValueError(f"notify[{i}].chat_id must be a numeric chat id when allowed_users is set")
            out.append(TelegramNotifier(read_secret(sp["bot_token_file"]), sp["chat_id"],
                                        sp.get("api_base", "https://api.telegram.org"),
                                        allowed_users=tuple(users)))
        elif kind == "webpush":
            if push_store is None:
                raise ValueError("webpush transport needs a push store")
            from .webpush import WebPushNotifier, parse_actions
            if override is None and "actions" in (cfg.get("webpush") or {}):
                override = parse_actions(cfg.get("webpush"))      # backward-compatible location
            out.append(WebPushNotifier(push_store, override))
            override = None
        elif kind == "apns":
            if apns_store is None:
                raise ValueError("apns transport needs a device store")
            if cfg.get("approver_api") is None:
                raise ValueError(f"notify[{i}]: the apns transport needs approver_api (the iPhone app registers "
                                 "and decides through it)")
            from .apns import ApnsNotifier, parse_config as parse_apns
            out.append(ApnsNotifier(apns_store, parse_apns(sp, f"notify[{i}]", read_secret)))
            if override is None and (cfg["approver_api"] or {}).get("actions") is not None:
                # the app's banner policy: its buttons and the app's own check (`banner_actions`) then agree
                override = parse_action_policy(cfg["approver_api"]["actions"], "approver_api.actions")
        else:
            raise ValueError(f"unknown notify transport {kind!r}")
        if override is not None:
            out[-1].action_policy = override
    if not out:
        raise ValueError("no notify transports configured")
    return out[0] if len(out) == 1 else MultiNotifier(out)


class FakeNotifier:
    """Test double: records sends, optionally auto-decides via a callback."""

    def __init__(self, on_send=None, supports_actions=(), type_name=None):
        self.sent = []
        self.notifications = []         # the Notification objects, parallel to `sent`
        self.resolutions = []           # (tag, status)
        self.resolved_notifications = []
        self.supports_actions = tuple(supports_actions)
        self.type_name = type_name      # which `type` this double stands in for (presence hold)
        self._on_send = on_send

    def send(self, n):
        self.sent.append({"title": n.title, "message": n.text, "url": n.url, "tag": n.tag,
                          "context": {"rid": n.rid, "risk": n.risk, "action_token": n.action_token}})
        self.notifications.append(n)
        if self._on_send:
            self._on_send(n.url)

    def resolved(self, n, status):
        self.resolutions.append((n.tag, status))
        self.resolved_notifications.append((n, status))
