"""Approver presence: hold push notifications while the approver is shown the request elsewhere.

The approval pages send a small heartbeat (`POST /presence`) while the tab is
visible, and the approver apps send one (`POST /v1/approver/presence`) while
the user is at the computer. This module keeps the last-seen state per user and
per tab, in memory only, and parses the `notify_presence` config. The
hold/release decisions live in the broker (`Broker._push`, `Broker.presence_tick`).

Presence alone never keeps a notification back for long: it only starts a short
wait (`ack_s`) for a device to confirm that it actually showed this request (a
display ack, see `Broker.display_ack`), and the notification is held past that
only for a device that did and that can get through Focus / Do Not Disturb.

The state is never exposed to the agent: only the SSO-authenticated approval
listener can write it, and nothing here reaches a client-API response.
"""
import re
import threading
import time

TRANSPORT_TYPES = ("ticker", "telegram", "webpush", "apns")
DEFAULTS = {"enabled": True, "ttl_s": 25, "fallback_s": 60, "ack_s": 5, "app_hold_s": 20,
            "transports": list(TRANSPORT_TYPES), "require_focus": False}
# What a display ack says about the device's alert. Only the first two let it hold the notification:
#   shown         the request is on screen (an approval page) or a banner was posted with no Focus in the way
#   breaks_focus  a banner was posted at a level that gets through Focus / Do Not Disturb
#   silenced      a banner was posted, but a Focus / Do Not Disturb the device cannot break through hides it
#   unknown       a banner was posted, and the device cannot tell whether a Focus hides it
ALERTS = ("shown", "breaks_focus", "silenced", "unknown")
ALERTS_THAT_HOLD = ("shown", "breaks_focus")
APP_TAB_PREFIX = "app-"     # presence tabs of approver apps (approver_api.presence_tab); never a page's
MIN_LIFE_MARGIN_S = 10      # never hold a request that expires before fallback_s + this
TAB_RE = re.compile(r"^[A-Za-z0-9_-]{1,32}$")


def _int(v):
    return isinstance(v, int) and not isinstance(v, bool)


def parse_config(raw, field="notify_presence"):
    """Validate `notify_presence` -> a full config dict. None means the defaults.
    Raises ValueError naming the field."""
    if raw is None:
        raw = {}
    if not isinstance(raw, dict):
        raise ValueError(f"{field} must be an object")
    for k in raw:
        if k not in DEFAULTS:
            raise ValueError(f"{field}.{k} is not a known option")
    out = {**DEFAULTS, **raw}
    for k in ("enabled", "require_focus"):
        if not isinstance(out[k], bool):
            raise ValueError(f"{field}.{k} must be true or false")
    if not _int(out["ttl_s"]) or not 10 <= out["ttl_s"] <= 120:
        raise ValueError(f"{field}.ttl_s must be a whole number of seconds from 10 to 120")
    if not _int(out["ack_s"]) or not 1 <= out["ack_s"] <= 30:
        raise ValueError(f"{field}.ack_s must be a whole number of seconds from 1 to 30")
    ah = out["app_hold_s"]
    if ah is not None and (not _int(ah) or not 5 <= ah <= 3600):
        raise ValueError(f"{field}.app_hold_s must be 5 to 3600 seconds, or null for no cap")
    fb = out["fallback_s"]
    if fb is not None and (not _int(fb) or not 5 <= fb <= 3600):
        raise ValueError(f"{field}.fallback_s must be 5 to 3600 seconds, or null for never")
    tr = out["transports"]
    if (not isinstance(tr, list) or not all(isinstance(t, str) and t in TRANSPORT_TYPES for t in tr)):
        raise ValueError(f"{field}.transports must be a list of {', '.join(TRANSPORT_TYPES)}")
    out["transports"] = list(dict.fromkeys(tr))
    return out


def describe(cfg):
    """One line for the Settings page."""
    if not cfg["enabled"]:
        return "Notifications are always sent immediately."
    fb = cfg["fallback_s"]
    tail = (f"sent after {fb} s if still waiting" if fb is not None
            else "never sent as a fallback")
    what = ", ".join(cfg["transports"]) or "none"
    return (f"Notifications ({what}) are held while an approval page or approver app here confirms it is showing "
            f"the request (else sent after {cfg['ack_s']} s); {tail}"
            + (f", or after {cfg['app_hold_s']} s when only an approver app confirms it"
               if cfg.get("app_hold_s") is not None else "")
            + ". Set in the broker config (notify_presence).")


class Presence:
    """Last heartbeat per user and per browser tab. Present = some tab of the user
    sent a visible beat younger than `ttl_s` and has not sent a hidden one since.
    All maps are bounded."""
    MAX_USERS = 64
    MAX_TABS = 16

    def __init__(self, ttl_s, clock=time.time):
        self.ttl_s = ttl_s
        self._clock = clock
        self._lock = threading.Lock()
        self._users = {}        # user -> {tab -> (visible, t)}

    def beat(self, user, visible, tab=""):
        now = self._clock()
        with self._lock:
            tabs = self._users.get(user)
            if tabs is None:
                while len(self._users) >= self.MAX_USERS:
                    del self._users[min(self._users, key=lambda u: max(
                        (t for _, t in self._users[u].values()), default=0))]
                tabs = self._users[user] = {}
            for k in [k for k, (_, t) in tabs.items() if now - t > self.ttl_s]:
                del tabs[k]
            if tab not in tabs:
                while len(tabs) >= self.MAX_TABS:
                    del tabs[min(tabs, key=lambda k: tabs[k][1])]
            tabs[tab] = (bool(visible), now)

    def present(self, user):
        return bool(self.present_tabs(user))

    def present_tabs(self, user):
        """The tabs of `user` that count as present now."""
        now = self._clock()
        with self._lock:
            return {k for k, (v, t) in (self._users.get(user) or {}).items() if v and now - t <= self.ttl_s}
