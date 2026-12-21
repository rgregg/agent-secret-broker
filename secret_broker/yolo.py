"""YOLO mode: for a human-chosen time (at most 8 hours), almost every request is approved without asking.

While it is on, a request that would have gone to the human (an approval prompt) is approved at once, whatever
its risk level, mode or policy (a client set to never auto-approve and an SSH key set to ask every time included).
It is still rated by the risk model first (a rating that arrives late is waited for), and every approval is audited
as `yolo_approved` with that risk, beside the usual `decided` event (channel `yolo`). Nothing standing is created
from it: no Always, timed grant, SSH rule or pinned host key, no credential written; a session it opens ends when the
window ends. What it cannot take back: values already released to the agent (env, http responses, downloads) and
what a command already did.

Requests already waiting when it is turned on are approved at that moment by the same rules (`yolo_approved` with
`yolo_waiting`, beside `decided` on channel `yolo`): their prompts on every transport are resolved like any other
decision, and the agents waiting on them get their results. What it does not cover keeps waiting for the human. The
confirmation step says how many it will approve. Turning it on and taking the waiting requests happen under `gate`,
the lock every request takes on its way to the human (`Broker._push`): a request is either already waiting (and
taken here) or reaches YOLO mode on its own way in, never both and never neither.

Not covered (they still wait for the human, see EXCLUDED; audited as `yolo_skipped`):
  store       `asb store` (a new credential, a new value, a host change) and `http --store-as`: permanent.
  credential  the human types the value on the approval page; there is nothing to approve without it.
  rules       an agent's proposal to change the broker's own approval rules: it would outlive the window.
  guidance    an agent's proposal to change the notes the risk model reads: the same.
  plan        a plan pre-approves calls for up to hours: it can outlast the window.

The agent cannot tell: a YOLO approval looks like a policy approval in its audit view (no channel, no approver),
and every `yolo_*` event is hidden from it.

Who can turn it on: only the signed-in approver, on the approval site (SSO + CSRF + origin checks), after a red
confirmation step. The agent API, the asb CLI, notification buttons and the approver apps cannot: the apps may only
turn it OFF. It lasts at most MAX_MINUTES from the moment it is turned on; turning it on again while it is on
starts a new window from that moment (never more than MAX_MINUTES from then). It ends by itself at the deadline,
can be turned off at any time, and is never persisted: a broker restart starts with it off.
"""
import threading

from . import clock

MAX_MINUTES = 8 * 60
CHOICES = (5, 15, 30, 60, 120, 240, 480)       # what the dashboard offers
EXCLUDED = {
    "store": "storing or changing a credential (its value, hosts or a new one) is permanent",
    "credential": "the value is typed by the human on the approval page",
    "rules": "a change to the broker's own approval rules outlives YOLO mode",
    "guidance": "a change to the notes the risk model reads outlives YOLO mode",
    "plan": "a plan pre-approves calls that can outlast YOLO mode",
}


def duration_text(minutes):
    """'15 minutes', '1 hour', '8 hours': whole hours read as hours."""
    if minutes >= 60 and minutes % 60 == 0:
        h = minutes // 60
        return f"{h} hour{'' if h == 1 else 's'}"
    return f"{minutes} minute{'' if minutes == 1 else 's'}"


def minutes_ok(minutes):
    """True for a whole number of minutes from 1 to MAX_MINUTES (the server-side cap)."""
    return isinstance(minutes, int) and not isinstance(minutes, bool) and 1 <= minutes <= MAX_MINUTES


class YoloState:
    """The in-memory on/off state. `on_end(state, reason, by)` is called exactly once per window that ends, reason
    "off" (turned off; `by` says who) or "expired" (its deadline passed).

    The deadline is kept on the monotonic clock (clock.mono): moving the wall clock (an NTP step, a resumed VM,
    anyone who can set the host's time) can neither extend nor shorten a window. The wall-clock `until` is for
    display and the audit only.

    Locks: `gate` (reentrant) serializes the end of a window with the broker's YOLO decisions, so no request is
    approved on the `yolo` channel after `yolo_off` / `yolo_expired` was reported (`on_end` runs under it).
    `_lock` is a leaf: nothing else is taken while it is held; `peek` takes only it."""

    def __init__(self, on_end=None, timers=True):
        self.gate = threading.RLock()
        self._lock = threading.Lock()
        self._state = None          # {"since", "until", "mono_until", "minutes", "by", "channel", "gen"}
        self._gen = 0
        self._timer = None
        self._timers = timers       # tests may drive expiry by calling sweep() themselves
        self.on_end = on_end

    def _view_locked(self):
        """A copy of the live window with its time left (`remaining`, seconds, from the monotonic deadline)."""
        st = dict(self._state)
        st["remaining"] = max(0.0, st["mono_until"] - clock.mono())
        return st

    def sweep(self):
        """End the window if its deadline has passed (reporting it once). Returns the ended state or None."""
        with self.gate:
            with self._lock:
                s = self._state
                ended = s if s is not None and clock.mono() >= s["mono_until"] else None
                if ended is not None:
                    self._state = None
            if ended is not None and self.on_end:
                self.on_end(dict(ended), "expired", None)
        return ended

    def state(self):
        """A copy of the current window (with `remaining`), or None when off. Ends (and reports) an expired one
        first."""
        self.sweep()
        with self._lock:
            return self._view_locked() if self._state else None

    def peek(self, gen=None):
        """Seconds left in the live window (`gen` given: only if it is still that window), else 0. Takes only the
        leaf lock and reports nothing: safe to call while holding any other lock."""
        with self._lock:
            s = self._state
            if s is None or (gen is not None and s["gen"] != gen):
                return 0.0
            return max(0.0, s["mono_until"] - clock.mono())

    def active(self):
        return self.state() is not None

    def remaining(self):
        s = self.state()
        return 0 if s is None else int(s["remaining"])

    def count(self, gen):
        """One more request approved in window `gen` (for yolo_off's `approved`)."""
        with self._lock:
            if self._state is not None and self._state["gen"] == gen:
                self._state["approved"] = self._state.get("approved", 0) + 1

    def enable(self, minutes, by, channel):
        """Turn it on for `minutes` from now (a fresh window even when it is already on). Raises ValueError for a
        duration outside 1..MAX_MINUTES. Returns (new state, the window it replaced or None)."""
        if not minutes_ok(minutes):
            raise ValueError(f"minutes must be a whole number from 1 to {MAX_MINUTES}")
        self.sweep()
        now, mono = clock.now(), clock.mono()
        with self._lock:
            prev = dict(self._state) if self._state else None
            self._gen += 1
            self._state = {"since": now, "until": now + minutes * 60, "mono_until": mono + minutes * 60,
                           "minutes": minutes, "by": by, "channel": channel, "gen": self._gen}
            st = self._view_locked()
            self._arm_locked(minutes * 60)
        return st, prev

    def disable(self, by):
        """Turn it off now. Returns the window that ended, or None when it was already off."""
        with self.gate:
            self.sweep()
            with self._lock:
                ended, self._state = self._state, None
                if self._timer is not None:
                    self._timer.cancel()
                    self._timer = None
            if ended is not None and self.on_end:
                self.on_end(dict(ended), "off", by)
        return ended

    def _arm_locked(self, delay):
        if self._timer is not None:
            self._timer.cancel()
            self._timer = None
        if not self._timers:
            return
        t = threading.Timer(delay + 0.5, self._tick)
        t.daemon = True
        t.start()
        self._timer = t

    def _tick(self):
        """The timer: end the window, or (it fired early) wait again for what is left of it."""
        if self.sweep() is None:
            with self._lock:
                if self._state is not None:
                    self._timer = None
                    self._arm_locked(max(1.0, self._state["mono_until"] - clock.mono()))

    def stop(self):
        """Cancel the expiry timer (shutdown). The state is dropped with the process."""
        with self._lock:
            if self._timer is not None:
                self._timer.cancel()
                self._timer = None


def _hm(t, tz):
    """'2:05 PM PST': a push body has no browser to put it in the reader's zone, so the display time zone."""
    from . import localtime
    return localtime.text(t, tz)


class YoloMixin:
    """The Broker side: turning it on and off, the audit and the notifications, and the approval itself."""

    def _init_yolo(self, timers=True):
        self.yolo = YoloState(on_end=self._yolo_ended, timers=timers)

    def yolo_state(self):
        return self.yolo.state()

    def yolo_enable(self, minutes, user, channel, peer=None, client_ip=None):
        """Turn YOLO mode on for `minutes` (1..MAX_MINUTES) and approve the requests already waiting that it
        covers. Only the approval site calls this, after the human's SSO, CSRF and confirmation checks. Raises
        ValueError for a bad duration (audited as yolo_refused). The state it returns carries `waiting_approved`
        (how many waiting requests it approved) and `waiting_rating` (how many more it approves once their rating
        arrives, if the window is still on then)."""
        # No request can reach the human between On and the sweep (see _push). `gate` is held across at most
        # MAX_PENDING decisions here: each only claims, audits and starts its release thread; never hold it
        # across slower I/O (a send, an upstream call), since every new request and Off wait for it.
        with self.yolo.gate:
            try:
                st, prev = self.yolo.enable(minutes, user, channel)
            except ValueError:
                self.log("yolo_refused", reason="bad duration", minutes=str(minutes)[:12], channel=channel,
                         user=user, peer=peer, client_ip=client_ip)
                raise
            self.log("yolo_on", minutes=minutes, until=_iso(st["until"]), channel=channel, user=user, peer=peer,
                     client_ip=client_ip, gen=st["gen"],
                     **({"replaced_until": _iso(prev["until"])} if prev else {}))
            took, later = self._yolo_take_waiting()
        if took or later:
            self.log("yolo_waiting_approved", approved=took, awaiting_rating=later, gen=st["gen"], user=user)
        also = (f" It also approved {took} waiting request{'' if took == 1 else 's'}." if took else "")
        if later:
            also += (f" {later} more waiting request{' is' if later == 1 else 's are'} approved once {'its' if later == 1 else 'their'} "
                     "risk rating arrives, if YOLO mode is still on.")
        self._yolo_notify("yolo-on", "YOLO mode is ON",
                          f"Almost every request is approved without asking until {_hm(st['until'], getattr(self, 'display_tz', None))} ({duration_text(minutes)}), "
                          f"whatever its risk.{also} Turn it off on the approval site or in the Approver app.",
                          st["until"])
        self._yolo_bump()
        st["waiting_approved"], st["waiting_rating"] = took, later
        return st

    def yolo_waiting(self):
        """A preview for the confirmation step of what turning YOLO mode on now would do to the requests waiting
        right now: (it would approve, still ask). What it actually takes is what is waiting when it is turned on."""
        rows = [r for r in self.pending() if self.clients.is_active(r.client["id"])]
        n = sum(1 for r in rows if self._yolo_excluded(r) is None)
        return n, len(rows) - n

    def _yolo_take_waiting(self):
        """Approve every waiting request YOLO mode covers, as if it had just arrived (called under `gate`, right
        after On). A request whose rating is still on its way is waited for off this thread, as on arrival; if
        the window ends first it simply stays with the human, who already has its prompt. Returns (approved now,
        left waiting for their rating). A request already waiting for its rating from an earlier On is left to that
        wait (one thread, counted once)."""
        took = later = 0
        for req in self.pending():
            if getattr(req, "_yolo_rating_wait", False):
                continue                            # an earlier On's thread decides it
            late = getattr(req, "_rating_late", None)
            if late is not None and self._yolo_excluded(req) is None:
                if not late.done():
                    req._yolo_rating_wait = True
                    threading.Thread(target=self._yolo_after_rating, args=(req, late, True), daemon=True).start()
                    later += 1
                    continue
                _take_rating(req, late)             # its done-callback may not have run yet
            if self._yolo_decide(req, waiting=True):
                took += 1
        return took, later

    def yolo_disable(self, user, channel, peer=None, client_ip=None):
        """Turn YOLO mode off now. Returns True when it was on. Allowed from the approval site and the apps."""
        return self.yolo.disable((user, channel, peer, client_ip)) is not None

    def _yolo_ended(self, st, reason, by):
        if reason == "off":
            who = by if isinstance(by, tuple) else (by, None, None, None)
            self.log("yolo_off", user=who[0], channel=who[1], peer=who[2], client_ip=who[3],
                     until=_iso(st["until"]), approved=st.get("approved", 0))
            text = f"Turned off by {who[0]}. Requests ask for approval again."
        else:
            self.log("yolo_expired", until=_iso(st["until"]), minutes=st["minutes"], by=st["by"])
            text = "Its time ran out. Requests ask for approval again."
        n = self._yolo_end_sessions(st["gen"]) if hasattr(self, "_sess") else 0
        if n:
            self.log("yolo_sessions_ended", sessions=n, gen=st["gen"])
        self._yolo_notify("yolo-off", "YOLO mode is off", text, None)
        self._yolo_bump()

    def _yolo_bump(self):
        if getattr(self, "approver", None) is not None:
            self.approver.feed.bump()       # the apps' long poll shows (or drops) the indicator now

    def _yolo_notify(self, tag, title, text, expires_at):
        """One no-button notification (no token, no decision link) on every transport."""
        import dataclasses  # noqa: F401
        import time
        from . import notify as notify_mod
        base = (self.cfg.get("approve_base_url") or "").rstrip("/")
        n = notify_mod.Notification(
            rid=f"{tag}-{int(time.time())}", tag="yolo", title=title, text=text, names=[], risk=None,
            url=base + "/", source="broker", summary=None, expires_at=expires_at or time.time() + 3600,
            actions=[], action_token=None, prompt=False,
            transport_actions={id(leaf): [] for leaf in notify_mod.leaves(self.notifier)})

        def send():
            try:
                self.notifier.send(n)
            except Exception:  # noqa: BLE001 -- the banner is on the site whatever a transport does
                self.log("yolo_notify_failed", warning="the YOLO mode notification could not be sent")
        self._notify_submit(send)

    def _yolo_excluded(self, req):
        """Why `req` still goes to the human while YOLO mode is on, or None."""
        if req.mode in EXCLUDED:
            return EXCLUDED[req.mode]
        if req.mode == "http" and req.spec.get("store_as"):
            return EXCLUDED["store"]                # --store-as creates a credential, as `asb store` does
        return None

    def _yolo_take(self, req):
        """Called where a request would go to the human. While YOLO mode is on, approve it on the `yolo` channel
        instead and return True. False (the human is asked as usual) when it is off, for an excluded kind, or when
        the decision could not be taken (e.g. a remote command whose host check failed).

        A rating still on its way (the model answered after the verdict deadline) is waited for first, off the
        request thread, so `yolo_risk` is the request's final rating; the request is decided (or pushed to the
        human, if YOLO mode ended meanwhile) when it arrives."""
        if getattr(req, "_yolo_checked", False):
            return False
        if self.yolo.peek() <= 0 and self.yolo.state() is None:
            return False
        late = getattr(req, "_rating_late", None)
        if late is not None and not late.done() and self._yolo_excluded(req) is None:
            req._rating_late = None
            threading.Thread(target=self._yolo_after_rating, args=(req, late), daemon=True).start()
            return True                             # settled later, by the thread
        return self._yolo_decide(req)

    def _yolo_after_rating(self, req, fut, waiting=False):
        import time
        _take_rating(req, fut, timeout=max(1.0, min(RATING_WAIT_S, req.expires - time.time() - 5)))
        try:
            if waiting:                             # it already waits for the human: nothing more to send
                try:
                    self._yolo_decide(req, waiting=True)
                finally:
                    req._yolo_rating_wait = False
                return
            with self.yolo.gate:                    # YOLO mode cannot come on between this and the human's prompt
                if not self._yolo_decide(req):
                    req._yolo_checked = True        # the human is asked as usual
                    self._push(req)
        except Exception as e:  # noqa: BLE001 -- a request must always settle
            if not waiting:
                self._fail_notify(req, e)

    def _yolo_decide(self, req, waiting=False):
        """Approve `req` on the `yolo` channel if the window is on and covers it. `waiting`: it was already with
        the human when YOLO mode came on (its prompt went out and is resolved like any other decision's)."""
        with self.yolo.gate:                        # the window cannot end (and be reported) while this decides
            st = self.yolo.state()
            if st is None or req.status != "pending":
                return False
            why = self._yolo_excluded(req)
            if why is not None:
                self.audit("yolo_skipped", req, reason=why, yolo_until=_iso(st["until"]))
                return False
            late = getattr(req, "late_rating", None)
            risk = late or (req.risk["level"] if req.risk else None)
            kw = {}
            if req.mode == "session":
                # never longer than what is left of the window (and the session ends with it: _yolo_ended)
                left = int(st["remaining"])
                kw["session_limits"] = {"ttl_s": max(sessions_floor(), min(left, req.spec["ttl_s"]))}
            if req.mode == "exec" and req.spec.get("host_state"):
                kw["exec_host"] = "once"            # run it, but never pin (or replace) a host key
            extra = {"yolo_waiting": True} if waiting else {}
            if not waiting:
                req._sent_to = []                   # no prompt went out: no transport is told it settled
            code, done = self.decide_via("yolo", req.id, "approve", "yolo", yolo=True, yolo_risk=risk,
                                         yolo_until=_iso(st["until"]), yolo_by=st["by"], yolo_gen=st["gen"],
                                         **extra, **kw)
            if done is None:
                if waiting:
                    if code == 410:                 # decided (or expired) meanwhile: nothing to say
                        return False
                else:
                    req._sent_to = None             # it goes to the human after all: every transport, as usual
                self.audit("yolo_skipped", req, reason=f"the decision was refused ({code})",
                           yolo_until=_iso(st["until"]))
                return False
            self.yolo.count(st["gen"])
            self.audit("yolo_approved", req, yolo_risk=risk, yolo_until=_iso(st["until"]), yolo_by=st["by"],
                       **({"late_rating": late} if late else {}), **extra)
            return True

    def _yolo_bound_session_locked(self, s, who):
        """A session opened by a YOLO approval (under the sessions lock): it ends with the window. Its deadline is
        moved to the window's end (now, if the window already ended), and _yolo_ended ends it early on Off."""
        gen = who.get("yolo_gen")
        if gen is None:
            return
        s.yolo_gen = gen
        left = self.yolo.peek(gen)                  # leaf lock only: safe under the sessions lock
        s.expires = min(s.expires, self.sessions_clock() + left)

    def _yolo_end_sessions(self, gen):
        """End every session a window opened (Off, or its deadline). Returns how many."""
        now = self.sessions_clock()
        with self._sess_lock:
            mine = [x for x in self._sess.values() if getattr(x, "yolo_gen", None) == gen]
            for x in mine:
                self._sess_end_locked(x, "revoked", now, actor="yolo_ended")
        return len(mine)


RATING_WAIT_S = 30          # how long a YOLO decision waits for a late rating before using the one it has


def _take_rating(req, fut, timeout=0):
    """Record a late rating on `req` from its future (its done-callback, _rating_arrived, may not have run yet)."""
    try:
        level = fut.result(timeout=timeout)[0]
        if level in ("low", "medium", "high"):
            req.late_rating = level
    except Exception:  # noqa: BLE001 -- no rating: the one already taken stands
        pass


def sessions_floor():
    from . import sessions as sessions_mod
    return sessions_mod.TTL_FLOOR


def _iso(t):
    import time
    return time.strftime("%Y-%m-%dT%H:%M:%SZ", time.gmtime(t))


# ---------------------------------------------------------------- the approval site
CSS = """
.yolo-banner{position:sticky;top:0;z-index:50;background:#b91c1c;color:#fff;padding:.6rem 1rem;display:flex;
flex-wrap:wrap;align-items:center;gap:.6rem 1rem;font-weight:600;border-bottom:.25rem solid #7f1d1d;
background-image:repeating-linear-gradient(45deg,rgba(0,0,0,.12) 0 12px,transparent 12px 24px)}
.yolo-banner b{font-size:1.05rem;letter-spacing:.04em}
.yolo-banner .yolo-left{font-variant-numeric:tabular-nums;font-size:1.05rem;background:rgba(0,0,0,.25);
padding:.1rem .5rem;border-radius:.4rem}
.yolo-banner form{margin:0 0 0 auto}
.yolo-banner button{background:#fff;color:#b91c1c;border-color:#fff}
.yolo-banner button:hover{background:#fee2e2}
.yolo-card{border:2px solid var(--danger)!important}
.yolo-card h2{color:var(--danger)}
.yolo-confirm{border:3px solid var(--danger);border-radius:.8rem;padding:1rem 1.2rem;background:var(--badbg)}
.yolo-confirm h1{color:var(--danger);margin-top:0}
.yolo-confirm ul{margin:.4rem 0 .8rem 1.2rem;padding:0}
.yolo-confirm label{display:flex;gap:.5rem;align-items:flex-start;font-weight:600;margin:.8rem 0}
.yolo-row{display:flex;flex-wrap:wrap;gap:.6rem;align-items:center}
"""

# Counts down every [data-yolo-until] element; at zero the page reloads (the broker has ended it by then).
JS = r'''
(function(){
  var els=document.querySelectorAll('[data-yolo-until]');
  if(!els.length)return;
  function tick(){
    var now=Date.now()/1000,done=false;
    els.forEach(function(el){
      var left=Math.max(0,Math.round(+el.getAttribute('data-yolo-until')-now));
      var h=Math.floor(left/3600),m=Math.floor(left%3600/60),s=('0'+left%60).slice(-2);
      el.textContent=h?h+':'+('0'+m).slice(-2)+':'+s:m+':'+s;
      if(left<=0)done=true;
    });
    if(done){setTimeout(function(){location.reload();},1500);return;}
    setTimeout(tick,1000);
  }
  tick();
})();
'''


def _esc(s):
    import html
    return html.escape(str(s), quote=True)


def _left(st, now):
    """Time left as m:ss, or h:mm:ss from an hour up (the JS countdown formats it the same way)."""
    left = max(0, int(st["remaining"]))
    h, m, sec = left // 3600, left % 3600 // 60, left % 60
    return f"{h}:{m:02d}:{sec:02d}" if h else f"{m}:{sec:02d}"


def _until_attr(st, now):
    """The countdown's end for the browser: now plus the monotonic time left (a moved wall clock cannot stretch it)."""
    return int(now + st["remaining"])


def banner_html(st, csrf, now):
    """The loud banner every approval-site page shows while YOLO mode is on, with its countdown and an Off button."""
    if st is None:
        return ""
    return ("<div class=yolo-banner role=alert>"
            "<b>&#9888; YOLO MODE IS ON</b>"
            "<span>Almost every request is approved without asking, whatever its risk "
            "(<a href='/settings#yolo' style='color:#fff'>what still asks</a>).</span>"
            f"<span>Ends in <span class=yolo-left data-yolo-until='{_until_attr(st, now)}'>{_left(st, now)}</span></span>"
            "<form method=post action=/yolo/off>"
            f"<input type=hidden name=csrf value='{_esc(csrf)}'>"
            "<button type=submit>Turn YOLO mode off</button></form></div>")


def _still_asks_html():
    return "".join(f"<li>{_esc(_KIND_LABEL[m])}: {_esc(why)}</li>" for m, why in EXCLUDED.items())


_KIND_LABEL = {
    "store": "Storing or changing a credential (asb store, http --store-as)",
    "credential": "Credential requests (asb request-credential)",
    "rules": "Rule proposals",
    "guidance": "Guidance proposals",
    "plan": "Plans (asb plan)",
}

_OUTLIVES = ("<ul>"
             "<li><b>Values already released stay with the agent</b>: a secret given to a command (env), an http "
             "response or a download cannot be taken back.</li>"
             "<li><b>What a command already did stays done</b>: root (sudo) and remote (exec) commands, http calls "
             "that changed something.</li>"
             "<li>Sessions and WebSocket sessions it opens are <b>ended when YOLO mode ends</b> (they never run "
             "longer than what is left of it).</li>"
             "<li>It writes nothing standing: no Always, timed grant, SSH rule, pinned host key or credential "
             "change.</li></ul>")


def settings_card_html(st, csrf, now):
    """The Settings tab's YOLO mode card: the duration picker (it leads to the red confirmation) or the Off button."""
    head = ("<section class='card yolo-card' id=yolo><h2>YOLO mode</h2>"
            "<p class=muted>For a time you choose, approve almost every request without asking: any existing "
            "credential, any risk, any agent, root and remote commands included. Each one is still rated and "
            f"recorded in the audit log. At most {duration_text(MAX_MINUTES)}; it ends by itself and on a broker restart."
            "</p><p class=muted>Still asked while it is on:</p><ul class=muted>" + _still_asks_html() + "</ul>")
    if st is not None:
        return (head + "<div class=yolo-row><b>On.</b> Ends in "
                f"<span class=yolo-left data-yolo-until='{_until_attr(st, now)}'>{_left(st, now)}</span>"
                f" (turned on by {_esc(st['by'])})."
                "<form method=post action=/yolo/off>"
                f"<input type=hidden name=csrf value='{_esc(csrf)}'>"
                "<button class='btn deny' type=submit>Turn YOLO mode off</button></form></div></section>")
    opts = "".join(f"<option value={m}{' selected' if m == 15 else ''}>{duration_text(m)}</option>" for m in CHOICES)
    return (head + "<form method=get action=/yolo class=yolo-row>"
            f"<select name=minutes aria-label='How long'>{opts}</select>"
            "<button class='btn deny' type=submit>Turn on YOLO mode&hellip;</button></form></section>")


def waiting_html(waiting):
    """The confirmation step's line about requests already waiting: (it will approve, they still ask)."""
    take, keep = waiting or (0, 0)
    if not take and not keep:
        return ""
    out = []
    if take:
        out.append(f"<b>Also approves the requests waiting when you turn it on</b> (about {take} right now), at "
                   "once, by the same rules.")
    if keep:
        out.append(f"{keep} waiting request{' is' if keep == 1 else 's are'} of a kind it does not cover and "
                   f"{'stays' if keep == 1 else 'stay'} with you.")
    if take:
        out.append("Settings says how many it approved.")
    return "<p class=yolo-waiting>" + " ".join(out) + " <a href=/>See them</a>.</p>"


def confirm_html(minutes, csrf, st, now, waiting=None):
    """The red confirmation step. Nothing is turned on until this form is posted with the box ticked. `waiting`
    is (requests already waiting it would approve, waiting ones it would leave to the human)."""
    again = (f"<p><b>It is already on</b> (ends in {_left(st, now)}). Turning it on again starts a new "
             f"window of {duration_text(minutes)} from now.</p>") if st is not None else ""
    return ("<div class=yolo-confirm>"
            f"<h1>&#9888; Turn on YOLO mode for {duration_text(minutes)}?</h1>"
            "<p><b>Almost every request any agent makes will be approved automatically, without asking you.</b> "
            "That means:</p><ul>"
            "<li>any existing credential can be used, sent to any of its allowed hosts, with any method;</li>"
            "<li>root (sudo) and remote (exec) commands run, including on hosts whose key changed (once, never pinned);</li>"
            "<li>SSH signatures, sessions and WebSocket messages are approved, even for clients and keys set to "
            "always ask;</li>"
            "<li>high-risk requests are approved too. The risk model still rates each one, but nothing is blocked.</li>"
            "</ul>" + waiting_html(waiting) +
            "<h2>Still asked</h2><p>These still come to you as approval prompts:</p>"
            f"<ul>{_still_asks_html()}</ul>"
            "<h2>What outlives it</h2>" + _OUTLIVES +
            f"<p>It ends by itself after {duration_text(minutes)}, when you turn it off, or when the broker restarts. "
            "Every approval is recorded in the audit log, tagged yolo with its risk. "
            "You get one notification now and one when it ends.</p>" + again +
            "<form method=post action=/yolo/on>"
            f"<input type=hidden name=csrf value='{_esc(csrf)}'>"
            f"<input type=hidden name=minutes value='{minutes}'>"
            "<label><input type=checkbox name=confirm value=yes required> "
            "I understand: almost every request will be approved without asking me, and what is already released "
            "or done cannot be taken back.</label>"
            "<div class=yolo-row><button class='btn deny' type=submit>Turn on YOLO mode</button>"
            "<a class=btn href=/settings>Cancel</a></div></form></div>")
