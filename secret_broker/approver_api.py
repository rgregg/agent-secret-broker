"""The optional `approver_api`, broker side: what the macOS approver app sees and decides.

- `AppNotifier` is an internal notify leaf (type `app`). `_push` reaches it like every other
  transport, after assessment and auto-approval and never held by presence, so a request becomes
  `notified` (and the app posts a banner) only when a human is really being asked.
- `AppFeed` is the long-poll version: it changes when a request is notified or settles, and when
  the pending set's fingerprint (ids, notified, risk, summary) changes.
- `request_view` is one pending request as the app shows it. Everything in it except the fixed
  fields is attacker-influenced text: it is cleaned of control characters and capped, the request
  details are the masked `request_details` view, and no secret value is ever in it.
- `decide` validates an app decision against `offered_actions` and goes through
  `Broker.decide_via("app", ...)`.
- API level 2 (the app asks `/pending?api=2`): the kinds only a page used to decide (a root or remote command,
  a held WebSocket message, a proposal, a plan, a WebSocket setup change) come with a `review`, the exact text
  the page shows (see approver_review), and are approvable only with that review's `digest` echoed back as
  `reviewed`. Level 1 (an older app, which cannot show it) still sees them as deny-only. A credential request
  whose value is typed on the page gets `entry_url` and stays deny-only: only that page can take a value.
- API level 4 (`/pending?api=4`): the approval options (docs/proposals/approval-options-inventory.md, the model of
  2026-12-30). Timed approvals are offered as `grant:<kind>:<minutes>` and Always as `always:<kind>`, kind `risk`
  (up to this request's rating; on a root command, every root command from that machine, timed only) or `any`
  (everything on this credential), with `grant_labels` / `always_labels` ({kind: what it covers}) and
  `grant_confirm` / `always_confirm` ({kind: the second-tap question}), the same words as the card, so the app
  composes no policy text. An app that does not know a kind ignores its action ids; `/decide` takes `grant_kind`
  beside `grant_minutes`, or `always: true` beside `grant_kind` for an Always. Every one is for the requesting client
  only; on a remote command or an SSH login it is pinned to that host and account.
- API level 3 (`/pending?api=3`, the apps of before 2026-12-30, which know the kinds exact, ceiling, host, any and
  root): the same, except that `risk` is offered and decided under the id the app knows, `ceiling` (`root` on a root
  command), with the new words in `grant_labels`, and no Always is offered. Levels 1-2 keep `grant:<minutes>`, which
  means `risk` and is offered only where it may be a one-tap choice (Broker.quick_grant_ok: not on a root command,
  an unrated request or one with a warning about which machine it is). The older `always` and `always_script` ids (a standing Always) are no
  longer offered at any level.
- API level 5 (`/pending?api=5`): rows also carry `choices` (appchoices: remembering or replacing a host key, a
  session's shorter limits, a plan's shorter duration, proposal entries and their expiry), and `/decide` takes them as
  `choices`; `Broker.decide_via` checks each as it does for the page's form.
- `target_complete`: whether `target` is the whole of what the broker would show on its page, nothing cut or
  stripped (a command line is kept to 200 characters, every target to TEXT_MAX, control characters are removed),
  and false whenever an approval covers more than `target` (and, for http, `details`) shows: a reviewed kind (its
  text is in `review`), an env command that runs a script or whose script is not visible, http that stores the
  response or whose headers or body are not in `details`, a store with allowed hosts, a WebSocket session, an
  ssh_sign whose server name disagrees with a pinned key (`_target_partial`). The iPhone's expanded notification
  approves a request with no review from `target` only when it is true.
- The approval prompt (level 3 and up): each request also carries `prompt` (its four facts: credential, description and its
  short form, risk, machine), `default_minutes` and `default_grant` (see `_prompt_view`).
- API version 4: `POST /devices` takes `features`. An iPhone that registers with `grant` gets "Allow N min" + Deny
  prompts (category ASB_GRANT_DENY_<N>, apns.grant_category) where it would get Approve + Deny and a timed approval
  is offered; its button sends `default_grant`. A device without it keeps ASB_APPROVE_DENY.
- The machine list (`/machines`, `/machines/remove`, `/machines/import`): the approver's names for IP addresses,
  host names and SSH host keys, shown wherever a host or the requesting machine appears. Writes are the
  approver's only; an agent can only propose names (`POST /v1/machines/propose` on the client API).

`/history` and `/history/request` are the approval site's History list and detail pop-over as JSON
(approver_history).

Timed grants (API version 5): the pending page carries `grants`, every active timed approval (an "Allow for N min" of
any kind, a root grant, a host grant) with what it covers in the Policies page's words, its credentials, its client and
when it ends, and `always_grants`, every Always grant (no end) the same way; `POST /grants/revoke` `{"id"}` ends either
early, as the Policies page's Revoke does (audited `grant_revoked`, `revoked_by: app:<user>`). An older standing
approval or an SSH rule is not listed and cannot be revoked here.

`handle` answers the `/v1/approver/*` routes on the client listener (dispatched before the client
key check). Every route but `config` needs the approver's OIDC bearer token; the agent's client key
is refused there, and a JWT authenticates nothing else.
"""
import collections
import hashlib
import hmac
import json
import re
import threading
import time
import urllib.parse

from . import apns as apns_mod
from . import appchoices as choices_mod
from . import quickprompt as quick_mod
from . import approver_review as review_mod
from . import machines as machines_mod
from . import prompt as prompt_mod
from . import notify, oidc
from . import presence as presence_mod
from . import request_details as details_mod

FETCH_JSON = None           # the verifier's fetch_json (None: oidc.default_fetch_json); tests patch this
POLL_S = 1.0                # how often a long poll re-checks the pending set's fingerprint
SUMMARY_MAX = 500
TEXT_MAX = 2000             # target lines, risk reasons
MAX_REASONS = 10
MAX_NOTIFIED = 4096         # rids remembered as notified (settled ones are forgotten at once)
BROWSER_ONLY = ("guidance", "rules", "credential", "plan", "sudo", "ws_message")   # only the page shows enough
_KEYS = frozenset({"id", "decision", "grant_minutes", "grant_kind", "always", "rule_scope", "device", "reviewed",
                   "confirmed", "choices"})
GRANT_KINDS = ("risk", "any")
LEVEL3_IDS = ("ceiling", "root")    # what a level-3 app calls `risk` (it knows only the kinds of before 2026-12-30)
_DIGEST = re.compile(r"[0-9a-f]{64}")
PREFIX = "/v1/approver"
BODY_MAX = 4096
WAIT_MAX = 25               # seconds a long poll may block
POLL_GRACE_S = 10           # an app device counts as long-polling this long after its last poll answered
MAX_POLLERS = 64
SILENT_S = 60               # an app device that has not polled for this long has gone silent (audited once)
SWEEP_S = 15                # how often the check-in monitor looks for silent devices
SETTLED_KEEP_S = 900        # settled requests the app was notified of are reported this long (`settled`)
MAX_SETTLED = 50
RETRY_AFTER_BUSY = "2"      # a poll that asked to wait but could not (waiter cap) backs off this long
REFUSAL_WINDOW_S = 60
API_VERSION = 7               # 2: reviews; 3: approval options; 4: device features; 5: timed grants; 6: risk and
#                               any kinds, Always grants, `always_grants`; 7: `quick`, level 5 `choices` (docstring)
API_LEVELS = (1, 2, 3, 4, 5)
_PRESENCE_KEYS = frozenset({"active", "device"})
_DEVICE_KEYS = frozenset({"token", "environment", "name", "features"})
_RECEIPT_KEYS = frozenset({"id", "device", "receipt", "alert"})
_DISPLAYED_KEYS = frozenset({"id", "device", "alert"})
_TAB_BAD = re.compile(r"[^A-Za-z0-9_-]")
_QINT = re.compile(r"^[0-9]{1,12}$")

# C0, DEL, C1; plus bidi overrides and zero-width characters, which can make plain text lie
_CTRL = re.compile("[\x00-\x1f\x7f-\x9f­؜᠎​-‏‪-‮⁠-⁯﻿]")
_CTRL_KEEP_NL = re.compile("[\x00-\x09\x0b-\x1f\x7f-\x9f­؜᠎​-‏‪-‮"
                           "⁠-⁯﻿]")


def clean(s, limit, keep_newlines=False):
    """`s` as plain display text: control and invisible characters removed, at most `limit` chars."""
    if s is None:
        return None
    return (_CTRL_KEEP_NL if keep_newlines else _CTRL).sub("", str(s))[:limit]


class AppFeed:
    """Version counter + condition for the app's long poll, and which requests were notified."""

    def __init__(self, clock=time.time, max_waiters=8):
        self._clock = clock
        self.max_waiters = max_waiters
        self._cv = threading.Condition()
        self._version = 0
        self._fp = None                 # the pending set's fingerprint when last observed
        self._waiting = 0
        self._notified = collections.OrderedDict()     # rid -> banner action ids
        # presence tab -> {"n": polls open, "t": last poll started or answered, "device": label, "silent": bool}
        self._polls = collections.OrderedDict()
        self._settled = collections.OrderedDict()      # rid -> {"id", "status", "t"}: notified, then settled

    @property
    def version(self):
        with self._cv:
            return self._version

    @property
    def waiting(self):
        with self._cv:
            return self._waiting

    def _bump_locked(self):
        self._version += 1
        self._cv.notify_all()

    def bump(self):
        with self._cv:
            self._bump_locked()

    def mark_notified(self, rid, banner_actions):
        with self._cv:
            self._notified[rid] = list(banner_actions)
            self._notified.move_to_end(rid)
            while len(self._notified) > MAX_NOTIFIED:
                self._notified.popitem(last=False)
            self._bump_locked()

    def notified(self, rid):
        """The banner action ids the app leaf was sent for `rid`, or None if it was not notified."""
        with self._cv:
            got = self._notified.get(rid)
            return None if got is None else list(got)

    def forget(self, rid):
        with self._cv:
            self._notified.pop(rid, None)

    def poll_started(self, tab, device=None):
        """A long poll from the app device whose presence tab is `tab` came in. Returns the check-in to audit:
        None, or {"device", "first": bool, "silent_s": seconds since its last poll} when the device is new
        since the broker started or comes back after going silent."""
        now = self._clock()
        with self._cv:
            st = self._polls.get(tab)
            event = None
            if st is None:
                while len(self._polls) >= MAX_POLLERS:
                    idle = [k for k, v in self._polls.items() if v["n"] <= 0]
                    if not idle:
                        return None
                    del self._polls[idle[0]]
                st = self._polls[tab] = {"n": 0, "t": now, "device": device or tab, "silent": False}
                event = {"device": st["device"], "first": True}
            elif st["silent"] or (st["n"] <= 0 and now - st["t"] > SILENT_S):
                event = {"device": device or st["device"], "first": False, "silent_s": int(now - st["t"])}
            st["n"] += 1
            st["t"] = now
            st["silent"] = False
            if device:
                st["device"] = device
            self._polls.move_to_end(tab)
            return event

    def sweep_silent(self):
        """App devices that stopped polling more than SILENT_S ago and are not yet marked silent: marks them
        and returns [{"device", "last_seen"}], each once per silence."""
        now = self._clock()
        out = []
        with self._cv:
            for st in self._polls.values():
                if not st["silent"] and st["n"] <= 0 and now - st["t"] > SILENT_S:
                    st["silent"] = True
                    out.append({"device": st["device"], "last_seen": int(st["t"])})
        return out

    def devices(self):
        """[{"device", "last_seen", "polling"}] for every app device seen since the broker started, latest first."""
        now = self._clock()
        with self._cv:
            rows = [{"device": st["device"], "last_seen": now if st["n"] > 0 else st["t"],
                     "polling": st["n"] > 0 or now - st["t"] <= POLL_GRACE_S} for st in self._polls.values()]
        return sorted(rows, key=lambda r: -r["last_seen"])

    def settled(self, rid, status):
        """A request the app was notified of settled: remembered for SETTLED_KEEP_S, so the app can tell
        "expired" from "decided elsewhere" when the row leaves its list."""
        with self._cv:
            if rid not in self._notified:
                return
            self._settled[rid] = {"id": rid, "status": status, "t": self._clock()}
            self._settled.move_to_end(rid)
            while len(self._settled) > MAX_SETTLED:
                self._settled.popitem(last=False)

    def recent_settled(self):
        now = self._clock()
        with self._cv:
            return [{"id": v["id"], "status": v["status"]} for v in self._settled.values()
                    if now - v["t"] <= SETTLED_KEEP_S]

    def poll_ended(self, tab):
        with self._cv:
            st = self._polls.get(tab)
            if st is not None:
                st["n"] = max(st["n"] - 1, 0)
                st["t"] = self._clock()

    def polling(self, tab):
        """True while that app device has a long poll open, or had one answered in the last POLL_GRACE_S.
        Presence from an app that is not polling (signed out, asleep, offline, an older app that does not say
        which device polls) never holds a notification."""
        with self._cv:
            st = self._polls.get(tab)
            return st is not None and (st["n"] > 0 or self._clock() - st["t"] <= POLL_GRACE_S)

    def _observe(self, fingerprint):
        """Compare the pending set with the last look; bump when it changed. True if it bumped.
        `fingerprint` runs outside the feed's lock (it takes the broker's)."""
        fp = fingerprint()
        with self._cv:
            changed = self._fp is not None and fp != self._fp
            self._fp = fp
            if changed:
                self._bump_locked()
            return changed

    def wait(self, since, timeout, fingerprint):
        """The current version, once it differs from `since` or `timeout` seconds pass. Answers at
        once when `since` is not the current version (a broker restart resets it) or when
        `max_waiters` calls are already waiting. While waiting, `fingerprint()` is re-checked every
        POLL_S, so a new, decided or re-rated request wakes the poll even without a notify."""
        self._observe(fingerprint)
        with self._cv:
            if since != self._version or self._waiting >= self.max_waiters or timeout <= 0:
                return self._version
            self._waiting += 1
        try:
            end = self._clock() + timeout
            while True:
                with self._cv:
                    if self._version != since:
                        return self._version
                    left = end - self._clock()
                    if left <= 0:
                        return self._version
                    self._cv.wait(min(POLL_S, left))
                    if self._version != since:
                        return self._version
                if self._observe(fingerprint):
                    return self.version
        finally:
            with self._cv:
                self._waiting -= 1


class AppNotifier:
    """The internal `app` notify leaf. Sending only records that the request was notified (and
    with which banner actions); it never raises, so it never fails or slows a request. It never
    carries the shared action token (the app decides through `offered_actions`), so its actions do
    not widen what a push/ha/telegram token may do; and reaching it alone is not a delivery that
    hides failing real transports (see notify._deliver)."""
    supports_actions = ("approve", "deny")
    carries_token = False
    counts_as_delivery = False

    def __init__(self, feed, action_policy=None):
        self.feed = feed
        self.action_policy = action_policy
        setattr(self, notify.TRANSPORT_TYPE_ATTR, "app")

    def send(self, n):
        try:
            self.feed.mark_notified(n.rid, [a.id for a in n.actions])
        except Exception:   # noqa: BLE001 -- never fails a request
            pass

    def resolved(self, n, status):
        try:
            self.feed.settled(n.rid, status)
            self.feed.forget(n.rid)
            self.feed.bump()
        except Exception:   # noqa: BLE001
            pass


class Approver:
    """What `Broker.approver` holds when `approver_api` is configured."""

    def __init__(self, cfg, verifier, feed, notifier, log=None):
        self.cfg, self.verifier, self.feed, self.notifier = cfg, verifier, feed, notifier
        self._log = log
        self.clock = time.time          # the refusal-audit window's clock (tests replace it)
        self._refused = {}              # reason -> {"t": window start, "n": suppressed in it}
        self._refused_lock = threading.Lock()
        self._monitor = None            # the check-in monitor thread, started by the first app poll
        self._monitor_lock = threading.Lock()

    def check_in(self, tab, device, peer):
        """An app device's long poll started: audit `approver_app_connected` when it is new since the broker
        started or back after going silent (coalesced: one line per connection, not per poll)."""
        ev = self.feed.poll_started(tab, device)
        self._start_monitor()
        if ev is not None and self._log is not None:
            extra = {} if ev["first"] else {"silent_s": ev["silent_s"]}
            self._log("approver_app_connected", device=ev["device"], first=ev["first"], peer=peer, **extra)

    def sweep(self):
        """Audit `approver_app_silent` once for each app device that stopped polling more than SILENT_S ago."""
        for ev in self.feed.sweep_silent():
            if self._log is not None:
                self._log("approver_app_silent", device=ev["device"], last_seen=ev["last_seen"], silent_after_s=SILENT_S)

    def _start_monitor(self):
        with self._monitor_lock:
            if self._monitor is not None:
                return
            self._monitor = threading.Thread(target=self._monitor_loop, daemon=True, name="asb-app-checkin")
        self._monitor.start()

    def _monitor_loop(self):
        while True:
            time.sleep(SWEEP_S)
            try:
                self.sweep()
            except Exception:   # noqa: BLE001 -- the monitor never dies
                pass

    def refused(self, reason, peer):
        """Audit one token refusal, coalesced: at most one `approver_auth_refused` line per reason
        per REFUSAL_WINDOW_S. Refusals inside a window are counted, and the count rides on the next
        line for that reason as `suppressed` (a count still open when refusals stop is not
        written). Only the fixed reason and the peer; never the token or its claims."""
        if reason not in oidc.REASONS:
            reason = "malformed"
        now = self.clock()
        with self._refused_lock:
            st = self._refused.get(reason)
            if st is not None and now - st["t"] < REFUSAL_WINDOW_S:
                st["n"] += 1
                return
            suppressed = st["n"] if st is not None else 0
            self._refused[reason] = {"t": now, "n": 0}
        if self._log is not None:
            extra = {"suppressed": suppressed} if suppressed else {}
            self._log("approver_auth_refused", reason=reason, peer=peer, **extra)

    def on_undelivered(self, n, failures):
        """Every real transport failed and only the app got the request: it stays pending (the app
        shows it), and the failure is logged by transport type and exception class, never text."""
        if self._log is None:
            return
        self._log("notify_failed", id=n.rid, transports=sorted({a for a, _ in failures}),
                  errors=sorted({b for _, b in failures}),
                  warning="no notification transport delivered this request; it waits in the approver app")


def setup(raw, allowed_user, log):
    """Parse `approver_api` and build the Approver, or None when it is not configured. Raises
    ValueError naming the field. Discovery runs once here; failing it logs one warning and the
    broker starts anyway (the API answers 503 until a refetch succeeds)."""
    cfg = oidc.parse_config(raw, allowed_user)
    if cfg is None:
        return None
    verifier = oidc.Verifier(cfg, fetch_json=FETCH_JSON)
    if not verifier.refresh():
        log("approver_api_discovery_failed",
            warning="approver_api: the identity provider's discovery document or keys could not be "
                    "fetched; the approver API answers 503 until they can")
    feed = AppFeed()
    return Approver(cfg, verifier, feed, AppNotifier(feed, cfg["actions"]), log)


def with_app_leaf(notifier, app, on_undelivered=None):
    """`notifier` with the app leaf among its leaves (unchanged if it already is), reporting
    app-only deliveries to `on_undelivered`."""
    if not any(leaf is app for leaf in notify.leaves(notifier)):
        inner = getattr(notifier, "transports", None)
        notifier = notify.MultiNotifier((list(inner) if isinstance(inner, list) else [notifier]) + [app])
    if isinstance(notifier, notify.MultiNotifier):
        notifier.on_undelivered = on_undelivered
    return notifier


def browser_only(req):
    """Requests an API level 1 app cannot approve (anything but a deny needs input there, or text it cannot show)."""
    return (req.mode in BROWSER_ONLY or (req.mode == "exec" and bool(req.spec.get("host_state")))
            or (req.mode == "exec" and _exec_hidden_at_level_1(req)))


def _exec_hidden_at_level_1(req):
    """A remote command a level 1 app could not show exactly (quickprompt.exec_hidden)."""
    return quick_mod.exec_hidden(req)


def _level3_id(req, kind):
    """The id a level-3 app knows `kind` by: `risk` is `ceiling` (`root` on a root command), `any` is `any`."""
    return ("root" if req.mode == "sudo" else "ceiling") if kind == "risk" else kind


def _grant_actions(broker, req, api):
    """The timed-grant (and, from level 4, Always) action ids for `req` at API level `api` (module docstring)."""
    kinds = broker.grant_kinds(req)[0]
    mins = broker.grant_durations()
    if api >= 4:
        return ([f"grant:{k}:{m}" for k in GRANT_KINDS if k in kinds for m in mins]
                + [f"always:{k}" for k in GRANT_KINDS if k in broker.always_kinds(req)[0]])
    if api == 3:
        return [f"grant:{_level3_id(req, k)}:{m}" for k in GRANT_KINDS if k in kinds for m in mins]
    return [f"grant:{m}" for m in mins] if broker.quick_grant_ok(req) else []     # an older app's one-tap Allow


def offered_actions(broker, req, api=1, rv=None, reviewed=True):
    """The decisions the app may offer (and `decide` accepts) for `req`, as action ids. At level 2 a kind with a
    review offers Approve only while the review has text (`rv`: its Review, computed when not given).
    `reviewed` False: a decision that sent no `reviewed` digest, so a kind with a review is held to level 1 (a
    level-3 `grant_kind` never stands in for the review; security review M1)."""
    if not reviewed and req.mode in review_mod.KINDS:
        api = 1                 # held to level 1: no grant_kind or Always stands in for the review (M1)
    if api >= 2 and reviewed and req.mode in review_mod.KINDS:
        rv = review_mod.review(broker, req) if rv is None else rv
        if rv is None or rv.text is None:
            return ["deny"]
        out = ["deny", "approve"]
        if not (req.mode == "exec" and req.spec.get("host_state")):
            out += _grant_actions(broker, req, api)
        return out
    if browser_only(req):
        return ["deny"]
    out = ["deny"]
    if req.mode == "exec" and req.spec.get("probe") != "ready":
        return out                      # the host check is unfinished or failed: deny only
    out.append("approve")
    if req.mode == "session" and api < 3:
        return out
    return out + _grant_actions(broker, req, api)


def apns_category(broker, rid, ids):
    """The iOS notification category for request `rid`, whose APNs push may offer the action ids `ids` (its action
    policy's): the buttons the Mac app's banner would have (`banner_actions` and `PendingRequest.bannerButtons`).
    A kind with a review, or one only a page decides, keeps Deny only and gets Review (or Open to enter value)."""
    with broker._lock:
        req = broker._by_id.get(rid)
    if req is None:
        return apns_mod.category_for_buttons(ids)
    rv = review_mod.review(broker, req)
    actions = offered_actions(broker, req, API_LEVELS[-1], rv)
    banner = list(ids)
    if rv is not None or browser_only(req):
        banner = [a for a in banner if a == "deny"]
    cat = apns_mod.category_for_buttons(banner, review=rv is not None and "approve" in actions,
                                        entry=review_mod.needs_value(req), approvable="approve" in actions)
    if cat == apns_mod.CATEGORIES["approve_deny"]:
        # design v2: "Allow N min" in place of Approve, where the banner may approve and a timed approval of this
        # request is offered (option 3, else 2; the approver's remembered N). Downgraded per device (apns.downgrade).
        g = broker._notify_grant(req, broker.grant_prefs.minutes(broker.cfg.get("allowed_user"),
                                                                  broker.grant_durations()))
        if g and f"grant:{g[0]}:{g[1]}" in actions and apns_mod.grant_category(g[1]):
            return apns_mod.grant_category(g[1])
    return cat


def app_policy(broker):
    """The action policy of the approver apps' banners: `approver_api.actions`, else the global `notify_actions`."""
    for leaf in notify.leaves(broker.notifier) if broker.notifier is not None else ():
        if isinstance(leaf, AppNotifier) and leaf.action_policy:
            return leaf.action_policy
    return broker.action_policy or notify.DEFAULT_POLICY


def quick_view(broker, req, actions=None, policy=None, rv=None):
    """The quick prompt (quickprompt) an approver app shows for `req` on its banner and expanded card: its main button's
    `action` is a level-4 action id the app sends as it is (`grant:risk:<minutes>`, `approve`), or `enter` (open
    `entry_url`). `actions`: offered_actions at level 4 (computed when not given); `policy`: the banner's action
    policy (app_policy when not given). A kind with a review offers its main button only while the review has text;
    the tap answers that review: `primary` then also has `reviewed` (the digest the app sends) and `confirm` (the
    review's second question, or None; the app sends `confirmed: true` when it is set, the tap being its answer)."""
    actions = offered_actions(broker, req, API_LEVELS[-1]) if actions is None else actions
    pol = policy or app_policy(broker)
    risk = req.risk.get("level") if req.risk and req.mode != "plan" else None
    allowed = notify.action_ids_for(pol, risk, ("approve", "deny"))
    may = ("approve" in allowed and "approve" in actions and not quick_mod.identity_warning(broker, req))
    mins = broker.grant_prefs.minutes(broker.cfg.get("allowed_user"), broker.grant_durations())
    g = broker._notify_grant(req, mins) if may else None
    gm = g[1] if g and f"grant:{g[0]}:{g[1]}" in actions else None
    q = quick_mod.view(may_approve=may, deny="deny" in allowed and "deny" in actions,
                       entry=quick_mod.needs_value(req), grant_minutes=gm, place="app")
    if q["primary"] is not None and q["primary"]["action"] != "enter" and req.mode in review_mod.KINDS:
        # the tap answers the review's question (Ryan, 2026-12-31: Approve is never hidden when the details do not fit;
        # the four facts are what a quick place decides on), so the app sends this digest as `reviewed` (and
        # `confirmed: true` when there is a `confirm`); a review that changed since is a 409
        rv = review_mod.review(broker, req) if rv is None else rv
        if rv is None or rv.text is None:
            q["primary"] = None
        else:
            q["primary"] = {**q["primary"], "reviewed": rv.digest, "confirm": rv.confirm}
    return q


def apns_quick(broker, rid, policy=None):
    """(category, main button or None) for an iPhone that registered the `quick` feature (apns.quick_category), or
    None when the request is gone. The main button is {"a": the action id to send, and for a kind with a review "r":
    its digest (`reviewed`) and "c": false}; it is the push's `asb.q`. A main button whose review asks a second question
    is left off the push (ASB_Q_NONE): the banner cannot show the question its tap would answer."""
    with broker._lock:
        req = broker._by_id.get(rid)
    if req is None:
        return None
    q = quick_view(broker, req, policy=policy)
    p = q["primary"]
    if p is not None and p.get("confirm"):
        # the push's own text cannot show the review's second question (a changed host key, all of a proposal, a
        # high plan, root), and the tap would answer it: the push has no main button, and the expanded card, which
        # shows the question, adds it from the request as the broker lists it then
        p = None
    cat = apns_mod.quick_category(p and p["action"], deny=q["deny"] is not None)
    if p is None:
        return cat, None
    # the button's title is the category's: a duration past what iOS has categories for falls back to Approve,
    # and then the tap approves once, never the grant
    action = "approve" if p["action"].startswith("grant:") and not cat.startswith(apns_mod.QUICK_PREFIX + "GRANT_") \
        else p["action"]
    return cat, {"a": action, **({"r": p["reviewed"], "c": bool(p["confirm"])} if p.get("reviewed") else {})}


def _details(broker, req):
    """The masked request details, with bidi and zero-width characters shown as `?` (as on the approval card)."""
    from .approver_history import displayable      # it imports this module
    if req.mode == "http":
        return displayable(broker.details_view(req))         # masked; None when request_details is off
    if req.mode == "env" and req.spec.get("scripts") and broker.details_cfg["enabled"]:
        return {"scripts": displayable(details_mod.scripts_view(req.spec["scripts"],
                                                                broker.details_cfg["max_script_bytes"]))}
    return None


def request_view(broker, req, api=1):
    """One pending request as the app shows it (plain text only; see the module docstring)."""
    banner = broker.approver.feed.notified(req.id) if broker.approver is not None else None
    rv = review_mod.review(broker, req) if api >= 2 else None
    actions = offered_actions(broker, req, api, rv)
    banner_actions = banner or []
    if rv is not None or browser_only(req):     # a banner cannot show the review: it may deny, or open the app on it
        banner_actions = [a for a in banner_actions if a == "deny"]
    what = broker._what(req)
    target = clean(what, TEXT_MAX, keep_newlines=True)
    risk = None
    if req.risk:
        risk = {"level": req.risk.get("level"),
                "reasons": [clean(r, TEXT_MAX) for r in (req.risk.get("reasons") or [])[:MAX_REASONS]]}
    return {
        "id": req.id,
        "mode": req.mode,
        "created": req.created,
        "expires": req.expires,
        "credentials": list(req.names),
        "client": {"name": clean(req.client.get("name"), 200), "id": req.client.get("id")},
        "summary": clean(req.summary, SUMMARY_MAX),
        "summary_source": req.summary_source,
        "risk": risk,
        "target": target,
        "target_complete": target == what and not _target_partial(broker, req),
        "details": _details(broker, req),
        "notified": banner is not None,
        "banner_actions": banner_actions,
        "actions": actions,
        "browser_url": broker._approve_url(req),
        **(_grant_view(broker, req, actions, api) if api >= 3 else {}),
        **(_prompt_view(broker, req, actions, api) if api >= 3 else {}),
        **({"quick": quick_view(broker, req, actions, rv=rv)} if api >= 4 else {}),
        **({"choices": choices_mod.view(broker, req) if "approve" in actions else {}} if api >= 5 else {}),
        **({"review": rv.view() if rv is not None else None,
            "hold": rv.hold if rv is not None else None,
            "entry_url": review_mod.entry_url(broker, req) if review_mod.needs_value(req) else None}
           if api >= 2 else {}),
    }


def _target_partial(broker, req):
    """True unless `target` is all an approval of this request is of, so a card that shows only `target` (and, for
    http, the `details` view) may approve it. Fails closed: a kind not named here is partial.

    - a reviewed kind (`approver_review.KINDS`): its text is in `review`, never in `target`;
    - http: partial when it stores the response in a credential, or when request details are off and it has
      headers or a body (they are then in no field the card sees);
    - env: the command line was cut (`Broker._what` keeps 200 characters), or it runs a script (its text is not in
      `target`), or its script is not visible;
    - store: a new or updated value with allowed hosts (`_what` leaves them out); a TLS pin change is whole;
    - session: a WebSocket session (its path, port and message policy are on the page only);
    - ssh_sign: the server's name disagrees with a pinned host key, or with the key saved under that name in the
      server directory (the page's red warning is not in `target`)."""
    sp = req.spec or {}
    if req.mode in review_mod.KINDS:
        return True
    if req.mode == "http":
        if sp.get("store_as"):
            return True
        return not broker.details_cfg["enabled"] and bool(sp.get("headers") or details_mod._raw_body(sp))
    if req.mode == "env":
        return bool(sp.get("scripts") or broker._script_not_visible(req.mode, sp)
                    or len(" ".join(sp.get("argv") or [])) > 200)
    if req.mode == "store":
        if sp.get("tls_change") is not None:
            return False        # tlspin.what: the credential, every host, each new pin and its source, old and after
        return sp.get("hosts_after") is None and bool(sp.get("allowed_hosts"))
    if req.mode == "session":
        return sp.get("kind") == "ws"
    if req.mode == "ssh_sign":
        naming = broker.server_naming(req)
        return bool(naming and (naming.get("pinned_mismatch") or naming.get("mismatch")))
    return True


def _prompt_view(broker, req, actions, api=4):
    """The approval prompt's four facts (prompt.facts; design v2), level 3: `prompt` {"credential", "description",
    "short", "ai" (the description is model-written, unverified), "risk", "machine"}; `default_minutes` (the
    approver's last "Allow for" duration, or 30) and `default_grant` (the action id the main "Allow for" button sends,
    `grant:risk:<minutes>`, at level 3 `grant:ceiling:<minutes>`, where Broker.quick_grant_ok allows it: never `any`,
    a root grant, an unrated request or one with a machine warning; a request rated high as any other)."""
    mins = broker.grant_prefs.minutes(broker.cfg.get("allowed_user"), broker.grant_durations())
    f = prompt_mod.facts(req, mins)
    want = f"grant:{'risk' if api >= 4 else _level3_id(req, 'risk')}:{mins}"
    default = want if want in actions and broker.quick_grant_ok(req) else None
    return {"prompt": {"credential": clean(f["credential"], 200), "description": clean(f["description"], SUMMARY_MAX),
                       "short": clean(f["short"], SUMMARY_MAX), "ai": f["ai"], "risk": f["risk"],
                       "machine": clean(f["machine"], 200)},
            "default_minutes": mins, "default_grant": default}


def _grant_view(broker, req, actions, api=4):
    """`grant_labels` and `grant_confirm` for the timed kinds `actions` offers, keyed by the id the app knows the
    kind by (level 3: `ceiling` or `root` for `risk`), and from level 4 `always_labels` and `always_confirm` for the
    Always kinds; plain text, cleaned."""
    out = {}
    views = [("grant:", False, "grant_labels", "grant_confirm")]
    if api >= 4:
        views.append(("always:", True, "always_labels", "always_confirm"))
    for prefix, always, lk, ck in views:
        offered = {a.split(":")[1] for a in actions if a.startswith(prefix)}
        labels, confirm = broker.grant_texts(req, always=always)[1:] if offered else ({}, {})
        key = (lambda k: k) if api >= 4 or always else (lambda k: _level3_id(req, k))
        out[lk] = {key(k): clean(labels[k], TEXT_MAX) for k in GRANT_KINDS if key(k) in offered and k in labels}
        out[ck] = {key(k): clean(confirm[k], TEXT_MAX) for k in GRANT_KINDS if key(k) in offered and k in confirm}
    return out


def fingerprint(broker):
    """What the long poll compares: one tuple per pending request, then YOLO mode's deadline."""
    feed = broker.approver.feed if broker.approver is not None else None
    st = broker.yolo_state()
    return tuple([(r.id, feed is not None and feed.notified(r.id) is not None,
                  r.risk.get("level") if r.risk else None, r.summary is not None,
                  r.spec.get("probe"), r.spec.get("host_state"), getattr(r, "ws_shown", None) is None)
                  for r in broker.pending()] + [("yolo", st["gen"] if st else None),
                                                ("grants", tuple(g["id"] for g in broker.active_grants()))])


def token_id(claims, token):
    """What the audit records for the token: its `jti`, else the first 16 hex chars of its SHA-256."""
    jti = (claims or {}).get("jti")
    if isinstance(jti, str) and jti:
        return clean(jti, 128)
    return hashlib.sha256(token.encode()).hexdigest()[:16]


def _parse(body):
    """Validated decision fields, or None when malformed."""
    if not isinstance(body, dict) or set(body) - _KEYS:
        return None
    decision = body.get("decision")
    gm, gk, always = body.get("grant_minutes"), body.get("grant_kind"), body.get("always", False)
    scope, device = body.get("rule_scope", "client"), body.get("device")
    reviewed, confirmed = body.get("reviewed"), body.get("confirmed", False)
    if decision not in ("approve", "deny"):
        return None
    if reviewed is not None and not (isinstance(reviewed, str) and _DIGEST.fullmatch(reviewed)):
        return None
    if not isinstance(confirmed, bool) or ((reviewed is not None or confirmed) and decision != "approve"):
        return None
    if gm is not None and (isinstance(gm, bool) or not isinstance(gm, int)):
        return None
    if gk is not None and (gk not in GRANT_KINDS + LEVEL3_IDS or (gm is None and always is not True)
                           or (gk in LEVEL3_IDS and gm is None)):
        return None
    if always not in (False, True, "script") or (always == "script" and gk is not None):
        return None
    if scope not in ("client", "any"):
        return None
    if device is not None and not (isinstance(device, str) and notify.DEVICE_RE.match(device)):
        return None
    if (gm is not None or always) and decision != "approve":
        return None
    if gm is not None and always:
        return None
    choices = choices_mod.parse(body.get("choices"))
    if choices is None or (choices and decision != "approve"):
        return None
    action = (f"always:{gk}" if always is True and gk is not None else f"grant:{gk}:{gm}" if gk is not None
              else f"grant:{gm}" if gm is not None
              else "always_script" if always == "script" else "always" if always else decision)
    return decision, gm, gk, always, scope, device, action, reviewed, confirmed, choices


def decide(broker, rid, body, user, peer, token_id):
    """An app decision -> (http status, body). 400 malformed or not offered, 404 unknown, 410
    already decided or expired, 409 the review changed (look again); nothing is claimed unless it
    is 200. An approval that sends `reviewed` is checked at API level 2: it must match the current
    review's digest, and a review with a `confirm` line needs `confirmed: true`."""
    p = _parse(body)
    if p is None or not isinstance(rid, str) or (isinstance(body, dict) and body.get("id", rid) != rid):
        return 400, {"ok": False}
    decision, gm, gk, always, scope, device, action, reviewed, confirmed, choices = p
    # `grant_kind` is a level-3 decision when it is a level-3 id (`ceiling`, `root`), else level 4 (`any` is offered
    # alike at both); without it grant:<m> is a level 1-2 decision, which means `risk`
    api = 3 if gk in LEVEL3_IDS else 4 if gk is not None else 1
    with broker._lock:
        broker._expire_locked()             # an expired request is 410, whatever else is wrong with the decision
        req = broker._by_id.get(rid)
    if req is None:
        return 404, {"ok": False}
    if req.status != "pending" or req.session is not None:
        return 410, {"ok": False}
    extra = {}
    if reviewed is not None:
        rv = review_mod.review(broker, req)
        if rv is None:
            return 400, {"ok": False}           # nothing to review: a level 1 decision
        if rv.text is None or not hmac.compare_digest(rv.digest, reviewed):
            if broker.approver is not None:
                broker.approver.feed.bump()     # wake the app's long poll: it shows the new review at once
            return 409, {"ok": False}           # changed or no longer approvable since the app showed it
        if rv.confirm is not None and not confirmed:
            return 400, {"ok": False}
        if action not in offered_actions(broker, req, max(api, 2), rv):
            return 400, {"ok": False}
        extra, bad = review_mod.decide_kwargs(broker, req, confirmed)
        if bad is not None:
            if bad == 409 and broker.approver is not None:
                broker.approver.feed.bump()
            return bad, {"ok": False}
    elif confirmed or action not in offered_actions(broker, req, api, reviewed=False):
        return 400, {"ok": False}
    # level 5: the page's other choices (appchoices); decide_via checks each one against the request, as for the page
    extra = choices_mod.decide_kwargs(req, choices, extra)
    if extra is None:
        return 400, {"ok": False}
    always_kind = gk if always is True and gk is not None else None
    code, _ = broker.decide_via("app", rid, decision, f"app:{user}", always=False if always_kind else always,
                                grant_minutes=gm,
                                grant_kind=("risk" if gk in LEVEL3_IDS else gk or "risk") if gm is not None else None,
                                always_kind=always_kind, rule_scope=scope, peer=peer, device=device,
                                token_id=token_id, **extra)
    if code == 200:
        return 200, {"ok": True}
    return (code if code in (404, 409, 410) else 400), {"ok": False}


# -- HTTP routes (client listener) -------------------------------------------------------------
def _web_url(base):
    """`approve_base_url` without its trailing `/`, when it is a plain http(s) address the apps may open:
    no user info, query or fragment. Anything else is left out, and the apps say they don't know it."""
    if not isinstance(base, str):
        return None
    base = base.rstrip("/")
    parts = urllib.parse.urlsplit(base)
    if parts.scheme not in ("https", "http") or not parts.hostname or "@" in parts.netloc \
            or parts.query or parts.fragment or "?" in base or "#" in base:
        return None
    return base


_ROUTES = {PREFIX + "/config": "GET", PREFIX + "/pending": "GET",
           PREFIX + "/decide": "POST", PREFIX + "/presence": "POST", PREFIX + "/displayed": "POST",
           PREFIX + "/yolo/off": "POST", PREFIX + "/history": "GET", PREFIX + "/history/request": "GET",
           PREFIX + "/devices": ("GET", "POST"), PREFIX + "/devices/remove": "POST", PREFIX + "/receipt": "POST",
           PREFIX + "/machines": ("GET", "POST"), PREFIX + "/machines/remove": "POST",
           PREFIX + "/machines/import": "POST", PREFIX + "/grants/revoke": "POST"}
MACHINES_IMPORT_MAX = 512 * 1024     # a whole network's names in one import
_APNS_ROUTES = (PREFIX + "/devices", PREFIX + "/devices/remove", PREFIX + "/receipt")     # 404 without `apns`
_BAD = object()             # a body or query read that already answered / was invalid


LINK_PATH = "/approver/link"            # on the approval site, behind the sign-in proxy
LINK_URL = "asb-approver://link"         # where it sends the browser back to the app
_LINK_STATE = re.compile(r"[A-Za-z0-9_-]{16,128}")      # fullmatch: `$` would also accept a trailing newline


def link_answer(broker, query):
    """`GET /approver/link?state=...` on the approval site -> (status, location or None, message or None).

    The approver apps open this page when the address the user typed answers like the approval site rather than
    the client API: it sits behind the same sign-in proxy and identity check as every page, so it tells only the
    approver where the client API is. On success it sends the browser to
    `asb-approver://link?state=<state>&api_url=<approver_api.api_url>`; the app accepts that only with the
    `state` it generated itself. The URL is not a secret (agents use it), so the page needs no CSRF token."""
    states = urllib.parse.parse_qs(query or "", keep_blank_values=True).get("state") or []
    if len(states) != 1 or not _LINK_STATE.fullmatch(states[0]):
        return 400, None, "This link does not come from the ASB Approver app. Start from Sign in in the app."
    app = broker.approver
    if app is None:
        return 404, None, ("This broker has no approver API. Add approver_api to its config and restart it.")
    api_url = app.cfg.get("api_url")
    if not api_url:
        return 404, None, ("This broker does not say where its client API is. Set approver_api.api_url in its config "
                           "(the URL agents use) and restart it, or enter that URL in the app instead.")
    return 303, LINK_URL + "?" + urllib.parse.urlencode({"state": states[0], "api_url": api_url}), None


def _reply(h, code, obj, headers=None):
    raw = json.dumps(obj).encode()
    h.send_response(code)
    h.send_header("Content-Type", "application/json")
    h.send_header("Cache-Control", "no-store")
    for k, v in (headers or {}).items():
        h.send_header(k, v)
    h.send_header("Content-Length", str(len(raw)))
    h.end_headers()
    h.wfile.write(raw)


def presence_tab(device):
    """The presence tab id for an app device: `app-<device>` with anything outside
    [A-Za-z0-9_-] replaced by `_`, at most 32 chars (presence.TAB_RE)."""
    if not device:
        return "app-unknown"
    return _TAB_BAD.sub("_", "app-" + device)[:32]


def _authenticate(h, broker, app):
    """-> (claims, token), or None once a refusal was answered. The bearer token is the only
    credential: a request that also carries the agent's client key is refused. Refusals share one
    rate bucket (no per-source state); valid tokens are limited per source IP."""
    peer = h._ip
    auth = h.headers.get("Authorization", "")
    token = auth[7:] if auth[:7].lower() == "bearer " else ""
    if h.headers.get("X-Client-Key") is not None or (auth and not token):
        claims, reason = None, ("malformed" if auth else "missing")
    else:
        claims, reason = app.verifier.verify(token)
    if claims is not None:
        if not broker.app_rate_ok(peer):
            h.close_connection = True
            _reply(h, 429, {"error": "rate limited"}, {"Retry-After": "60"})
            return None
        return claims, token
    h.close_connection = True
    if not broker.app_unauth_ok(peer):
        _reply(h, 429, {"error": "rate limited"}, {"Retry-After": "60"})
        return None
    app.refused(reason, peer)
    if reason == "jwks_unavailable":
        _reply(h, 503, {"error": "identity provider unavailable"}, {"Retry-After": "30"})
    else:
        _reply(h, 401, {"error": "unauthorized"}, {"WWW-Authenticate": "Bearer"})
    return None


def _read_json(h, limit=BODY_MAX):
    """The JSON body (any JSON value; None when unparseable), or _BAD once 413/400 was answered."""
    try:
        n = int(h.headers.get("Content-Length", ""))
    except ValueError:
        n = -1
    if n > limit:
        h.close_connection = True
        _reply(h, 413, {"error": "request too large"})
        return _BAD
    if n < 0:
        h.close_connection = True
        _reply(h, 400, {"error": "bad request"})
        return _BAD
    try:
        return json.loads(h.rfile.read(n).decode("utf-8"))
    except (ValueError, UnicodeDecodeError, RecursionError):
        return None


def _qint(q, key):
    """-> int, None when absent, or _BAD when not a plain non-negative integer."""
    vals = q.get(key)
    if not vals:
        return None
    return int(vals[-1]) if _QINT.match(vals[-1]) else _BAD


def _pending(h, broker, app, query):
    q = urllib.parse.parse_qs(query, keep_blank_values=True)
    since, wait, api = _qint(q, "since"), _qint(q, "wait"), _qint(q, "api")
    if since is _BAD or wait is _BAD or api is _BAD:
        return _reply(h, 400, {"error": "bad request"})
    devices = q.get("device") or []
    device = devices[-1] if devices else None
    if device is not None and not notify.DEVICE_RE.fullmatch(device):
        return _reply(h, 400, {"error": "bad request"})
    api = min(max(api or 1, 1), API_LEVELS[-1])     # a newer app than this broker gets this broker's newest
    wait = min(wait or 0, WAIT_MAX)
    since = -1 if since is None else since          # never a version: answers at once
    t0 = time.monotonic()
    tab = presence_tab(device) if device is not None else None
    if tab is not None:                 # this device is polling: its presence may hold a notification
        app.check_in(tab, device, h._ip)
    try:
        version = app.feed.wait(since, wait, lambda: fingerprint(broker))
    finally:
        if tab is not None:
            app.feed.poll_ended(tab)
    headers = {}
    # Asked to wait, got nothing new, and was not made to wait: the waiter cap was hit. Ask the
    # app to back off rather than let it spin.
    if wait > 0 and version == since and time.monotonic() - t0 < min(1.0, wait / 2):
        headers["Retry-After"] = RETRY_AFTER_BUSY
    rows = [request_view(broker, r, api) for r in broker.pending()]     # oldest first
    # `settled`: requests the app was notified of that settled lately, with how they ended, so the app can turn
    # their banner into "Expired: ..." (and keep it in its missed list) instead of removing it silently
    _reply(h, 200, {"version": version, "requests": rows, "settled": app.feed.recent_settled(),
                    "yolo": yolo_view(broker), "grants": grants_view(broker),
                    "always_grants": always_grants_view(broker)}, headers)


def _history(h, broker, p, query):
    """`GET /history?limit=N` (the newest finished requests) and `GET /history/request?id=ID` (one in full); see
    approver_history."""
    from . import approver_history as hist_mod     # it imports this module
    from . import history as history_mod
    q = urllib.parse.parse_qs(query, keep_blank_values=True)
    if p == PREFIX + "/history":
        limit = _qint(q, "limit")
        if limit is _BAD:
            return _reply(h, 400, {"error": "bad request"})
        limit = min(max(hist_mod.LIST_DEFAULT if limit is None else limit, 1), hist_mod.LIST_MAX)
        return _reply(h, 200, hist_mod.list_view(broker, limit))
    ids = q.get("id") or []
    if len(ids) != 1 or not history_mod.valid_id(ids[0]):
        return _reply(h, 400, {"error": "bad request"})
    code, body = hist_mod.detail_view(broker, ids[0])
    if code == 200:
        broker.log("request_detail_viewed", peer=h._ip, client_ip=h.client_address[0], request_id=ids[0],
                   channel="app")
    return _reply(h, code, body)


def yolo_view(broker):
    """YOLO mode as the apps show it: None when off, else its deadline (epoch seconds) and the seconds left.
    The apps can only turn it off (POST yolo/off); turning it on is the approval site's alone."""
    st = broker.yolo_state()
    if st is None:
        return None
    return {"until": int(time.time() + st["remaining"]), "remaining_s": int(st["remaining"])}


def grants_view(broker):
    """Every active timed grant as the apps list it, soonest to end first: `id`, `kind` (risk, any, root, or an
    older exact, ceiling or host), `covers` (the Policies page's words), `credentials`, `client` and `client_name`
    (`*`: any client), `minutes`, `until` (epoch seconds) and `remaining_s`. Plain text, cleaned. Always grants are
    in always_grants_view (an older app reads `until` as a number)."""
    out = []
    for r in broker.standing_rows():        # also ends a root or host grant whose client lost the right
        if r["kind"] != "timed":
            continue
        out.append({**_grant_row(broker, r), "minutes": r["minutes"], "until": int(r["expires_at"]),
                    "remaining_s": int(r["left_s"])})
    out.sort(key=lambda g: (g["until"], g["id"]))
    return out


def always_grants_view(broker):
    """Every Always grant (no end; revoked with /grants/revoke like a timed one), newest first: `id`, `kind` (risk
    or any), `covers`, `credentials`, `client`, `client_name`. An older standing approval or SSH rule is not here:
    only the approval site lists and revokes those."""
    out = [_grant_row(broker, r) | {"created_at": r["created_at"]}
           for r in broker.standing_rows() if r["kind"] == "always" and r.get("grant")]
    out.sort(key=lambda g: (-(g["created_at"] or 0), g["id"]))
    for g in out:
        del g["created_at"]
    return out


def _grant_row(broker, r):
    cid = r["client"]
    c = broker.clients.get(cid) if cid and cid != "*" else None
    return {"id": r["id"], "kind": r.get("grant_kind") or "any", "covers": clean(r["covers"], TEXT_MAX),
            "credentials": [clean(n, 120) for n in r["names"]], "client": cid,
            "client_name": clean((c or {}).get("name") or ("any client" if cid == "*" else ""), 120)}


def _revoke_grant(h, broker, body, user):
    """`POST /grants/revoke` `{"id"}`: end one active timed or Always grant early. 404 when it is not one
    (expired, revoked, or an older standing approval or SSH rule, which only the approval site revokes)."""
    gid = body.get("id") if isinstance(body, dict) else None
    if not isinstance(body, dict) or set(body) != {"id"} or not isinstance(gid, str) or not re.fullmatch(
            r"[0-9a-f]{1,16}", gid):
        return _reply(h, 400, {"ok": False})
    if gid not in {g["id"] for g in broker.active_grants()}:
        return _reply(h, 404, {"ok": False})
    if not broker.revoke_grant(gid, f"app:{user}", peer=h._ip, client_ip=h.client_address[0]):
        return _reply(h, 404, {"ok": False})
    if broker.approver is not None:
        broker.approver.feed.bump()         # the apps' long polls see it gone at once
    return _reply(h, 200, {"ok": True})


def _presence(h, broker, body):
    if (not isinstance(body, dict) or set(body) - _PRESENCE_KEYS
            or not isinstance(body.get("active"), bool)):
        return _reply(h, 400, {"ok": False})
    device = body.get("device")
    if device is not None and not (isinstance(device, str) and notify.DEVICE_RE.match(device)):
        return _reply(h, 400, {"ok": False})
    if broker.presence_cfg["enabled"]:          # disabled: nothing is held; accept and ignore
        if not broker.presence_beat(broker.cfg["allowed_user"], body["active"],
                                    presence_tab(device), h._ip):
            return _reply(h, 429, {"ok": False})
    _reply(h, 200, {"ok": True})


def _devices(h, broker, method, body, user):
    """`GET /v1/approver/devices` lists the iPhones registered for APNs (never their tokens); `POST` registers one:
    `{"token": <hex>, "environment": "production"|"sandbox", "name"?, "features"?}` -> `{"ok": true, "id": <device id>}`
    (`features`, API version 4: what the app can show; `grant` = the "Allow N min" categories). The same
    token again updates its entry. 400 for a bad body, 409 over the device limit."""
    store = broker.apns.store
    if method == "GET":
        return _reply(h, 200, {"devices": store.view(user)})
    if (not isinstance(body, dict) or set(body) - _DEVICE_KEYS or not isinstance(body.get("token"), str)
            or not isinstance(body.get("environment"), str)
            or ("name" in body and not isinstance(body["name"], str))
            or ("features" in body and not (isinstance(body["features"], list) and len(body["features"]) <= 16
                                            and all(isinstance(f, str) for f in body["features"])))):
        return _reply(h, 400, {"ok": False})
    try:
        did, created = store.add(user, body["token"], body["environment"], body.get("name"), body.get("features"))
    except ValueError as e:
        if str(e) == "too_many":
            return _reply(h, 409, {"ok": False, "error": "too many devices; remove one first"})
        return _reply(h, 400, {"ok": False})
    broker.log("apns_device_registered", device=did, environment=body["environment"], created=created,
               name=apns_mod.clean_name(body.get("name")), peer=h._ip)
    _reply(h, 200, {"ok": True, "id": did})


_MACHINE_KEYS = {"name", "addresses", "fingerprints", "note", "replace_from", "add"}


def _machines(h, broker, sub, body, user):
    """The machine list, from the app. `POST /machines` `{"name", "addresses": [...], "fingerprints"?, "note"?,
    "replace_from"?}` saves one machine with exactly those addresses; with `"add": true` the addresses are added to
    the machine's own ("Name this machine"). `POST /machines/remove` `{"name"}`. `POST /machines/import` takes the
    same JSON as the dashboard's import (a list, or `{"machines": [...]}`) and merges it. Each change is audited."""
    store = broker.machines
    if sub == "/import":
        entries, problems = machines_mod.parse_entries(body)
        if not entries:
            return _reply(h, 400, {"ok": False, "error": "no valid machines", "problems": problems[:20]})
        out = store.import_entries(entries, user, "app")
        return _reply(h, 200, {"ok": True, **out, "problems": problems[:20]})
    if sub == "/remove":
        if not isinstance(body, dict) or set(body) != {"name"} or not isinstance(body["name"], str):
            return _reply(h, 400, {"ok": False})
        return _reply(h, 200, {"ok": True, "removed": store.remove(body["name"], user, "app")})
    if (not isinstance(body, dict) or set(body) - _MACHINE_KEYS or not isinstance(body.get("name"), str)
            or not isinstance(body.get("addresses", []), list)
            or not isinstance(body.get("fingerprints", []), list)
            or not isinstance(body.get("note") or "", str)
            or not isinstance(body.get("replace_from") or "", str)):
        return _reply(h, 400, {"ok": False})
    if body.get("add"):
        addrs = body.get("addresses") or []
        if len(addrs) != 1 or body.get("fingerprints") or body.get("replace_from"):
            return _reply(h, 400, {"ok": False, "error": "add takes exactly one address"})
        ok, msg = store.add_address(body["name"], addrs[0], user, "app")
    else:
        ok, msg = store.set(body["name"], body.get("addresses") or [], body.get("fingerprints") or [],
                            body.get("note"), user, "app", replace_from=body.get("replace_from"))
    if not ok:
        return _reply(h, 400, {"ok": False, "error": msg})
    _reply(h, 200, {"ok": True, "machine": store.entry(body["name"])})


def _devices_remove(h, broker, body, user):
    """`POST /v1/approver/devices/remove` `{"id"}`: stop pushing to that iPhone (the app calls it on sign-out)."""
    if (not isinstance(body, dict) or set(body) != {"id"} or not isinstance(body["id"], str)
            or not apns_mod.DEVICE_ID_RE.fullmatch(body["id"])):
        return _reply(h, 400, {"ok": False})
    removed = broker.apns.store.remove(body["id"], user)
    if removed:
        broker.log("apns_device_removed", device=body["id"], peer=h._ip)
    _reply(h, 200, {"ok": True, "removed": removed})


def _receipt(h, broker):
    """`POST /v1/approver/receipt` `{"id", "device", "receipt", "alert"}`, from the iOS app's notification service
    extension when a prompt arrives. No bearer token: the receipt nonce came in that very push (128 bits, one per
    device and request), and a receipt can do nothing but mark that push delivered. The nonce is checked first, so a
    real receipt is never rate limited; only misses count, per peer (`ApnsNotifier.receipt_miss`), so junk cannot
    crowd out real receipts or spend the app's refused-token bucket. 200 when it matched, 404 otherwise (whatever
    was wrong), 429 once a peer sends too many misses."""
    peer = h._ip
    if h.headers.get("X-Client-Key") is not None:
        h.close_connection = True
        return _reply(h, 401, {"error": "unauthorized"})
    body = _read_json(h)
    if body is _BAD:
        return
    good = (isinstance(body, dict) and set(body) == _RECEIPT_KEYS
            and all(isinstance(body[k], str) for k in _RECEIPT_KEYS)
            and 0 < len(body["id"]) <= 64 and apns_mod.DEVICE_ID_RE.fullmatch(body["device"]))
    if good and broker.apns.receipt(body["id"], body["device"], body["receipt"], body["alert"]):
        return _reply(h, 200, {"ok": True})
    if broker.apns.receipt_miss(peer):
        h.close_connection = True
        return _reply(h, 429, {"error": "rate limited"}, {"Retry-After": "60"})
    _reply(h, 404 if good else 400, {"ok": False})


def _displayed(h, broker, body):
    """`POST /v1/approver/displayed` {"id", "device", "alert"}: the app posted its banner for this request. `alert`
    says whether the banner can be seen (presence.ALERTS). Only an ack whose alert is `shown` or `breaks_focus`, from
    a device that is present and long-polling, keeps the other notifications held (Broker.display_ack)."""
    if (not isinstance(body, dict) or set(body) - _DISPLAYED_KEYS or not isinstance(body.get("id"), str)
            or not 0 < len(body["id"]) <= 64 or body.get("alert") not in presence_mod.ALERTS
            or not isinstance(body.get("device"), str) or not notify.DEVICE_RE.fullmatch(body["device"])):
        return _reply(h, 400, {"ok": False})
    held = False
    if broker.presence_cfg["enabled"]:
        held = broker.display_ack(broker.cfg["allowed_user"], body["id"], presence_tab(body["device"]),
                                  body["alert"], device=body["device"])
    _reply(h, 200, {"ok": True, "held": bool(held)})


def handle(h, broker, method, path):
    """Answer `path` if it is an approver API path; True when it was. Without `approver_api`
    configured every such path is 404 and nothing else happens."""
    u = urllib.parse.urlsplit(path)
    p = u.path
    if not (p == PREFIX or p.startswith(PREFIX + "/")):
        return False
    app = broker.approver
    want = _ROUTES.get(p)
    if app is None or want is None or (p in _APNS_ROUTES and broker.apns is None):
        _reply(h, 404, {"error": "not found"})
        return True
    if method not in (want if isinstance(want, tuple) else (want,)):
        _reply(h, 405, {"error": "method not allowed"})
        return True
    if p == PREFIX + "/config":
        cfg = app.cfg
        body = {"issuer": cfg["issuer"], "client_id": cfg["client_id"],
                "scopes": list(cfg["scopes"]), "api_version": API_VERSION}
        # The approval site's address, for the apps' "Open broker": they sign in at the client API and
        # may never have been told the site's address.
        web = _web_url(broker.cfg.get("approve_base_url"))
        if web:
            body["web_url"] = web
        if broker.apns is not None:     # the iOS app registers for push only where the broker can send it
            body["apns_topic"] = broker.apns.topic
        _reply(h, 200, body)
        return True
    if p == PREFIX + "/receipt":
        _receipt(h, broker)
        return True
    auth = _authenticate(h, broker, app)
    if auth is None:
        return True
    claims, token = auth
    if p == PREFIX + "/pending":
        _pending(h, broker, app, u.query)
        return True
    if p in (PREFIX + "/history", PREFIX + "/history/request"):
        _history(h, broker, p, u.query)
        return True
    user = claims.get(app.cfg["username_claim"])
    if p == PREFIX + "/devices" and method == "GET":
        _devices(h, broker, method, None, user)
        return True
    if p == PREFIX + "/machines" and method == "GET":
        _reply(h, 200, {"machines": broker.machines.entries(), "proposals": broker.machines.staged()})
        return True
    body = _read_json(h, MACHINES_IMPORT_MAX if p == PREFIX + "/machines/import" else BODY_MAX)
    if body is _BAD:
        return True
    if p.startswith(PREFIX + "/machines"):
        _machines(h, broker, p[len(PREFIX + "/machines"):], body, user)
        return True
    if p == PREFIX + "/presence":
        _presence(h, broker, body)
        return True
    if p == PREFIX + "/grants/revoke":
        _revoke_grant(h, broker, body, user)
        return True
    if p == PREFIX + "/devices":
        _devices(h, broker, method, body, user)
        return True
    if p == PREFIX + "/devices/remove":
        _devices_remove(h, broker, body, user)
        return True
    if p == PREFIX + "/displayed":
        _displayed(h, broker, body)
        return True
    if p == PREFIX + "/yolo/off":      # off only: an app (or anything holding its token) can never turn it on
        if not isinstance(body, dict) or body:
            _reply(h, 400, {"ok": False})
            return True
        was = broker.yolo_disable(claims.get(app.cfg["username_claim"]), "app", h._ip)
        _reply(h, 200, {"ok": True, "was_on": was})
        return True
    rid = body.get("id") if isinstance(body, dict) else None
    code, out = decide(broker, rid, body, user, h._ip,
                       token_id(claims, token))
    _reply(h, code, out)
    return True
