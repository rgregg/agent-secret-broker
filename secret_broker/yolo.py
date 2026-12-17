"""YOLO mode: for a short, human-chosen time, every request is approved without asking.

While it is on, a request that would have gone to the human (an approval prompt) is approved at once, whatever
its risk level, mode or policy (a client set to never auto-approve and an SSH key set to ask every time included).
It is still rated by the risk model first, and every approval is audited as `yolo_approved` with that risk, beside
the usual `decided` event (channel `yolo`). Nothing standing is ever created from it: no Always, timed grant, SSH
rule or pinned host key, so when it ends the broker behaves exactly as before.

Not covered (they still wait for the human, see EXCLUDED):
  credential  the human types the value on the approval page; there is nothing to approve without it.
  rules       an agent's proposal to change the broker's own approval rules: it would outlive the window.
  guidance    an agent's proposal to change the notes the risk model reads: the same.
  plan        a plan pre-approves calls for up to hours: longer than the window.

Who can turn it on: only the signed-in approver, on the approval site (SSO + CSRF + origin checks), after a red
confirmation step. The agent API, the asb CLI, notification buttons and the approver apps cannot: the apps may only
turn it OFF. It lasts at most MAX_MINUTES from the moment it is turned on; turning it on again while it is on
starts a new window from that moment (never more than MAX_MINUTES from then). It ends by itself at the deadline,
can be turned off at any time, and is never persisted: a broker restart starts with it off.
"""
import threading

from . import clock

MAX_MINUTES = 60
CHOICES = (5, 15, 30, 60)       # what the dashboard offers
EXCLUDED = {
    "credential": "the value is typed by the human on the approval page",
    "rules": "a change to the broker's own approval rules outlives YOLO mode",
    "guidance": "a change to the notes the risk model reads outlives YOLO mode",
    "plan": "a plan pre-approves calls for longer than YOLO mode lasts",
}


def minutes_ok(minutes):
    """True for a whole number of minutes from 1 to MAX_MINUTES (the server-side cap)."""
    return isinstance(minutes, int) and not isinstance(minutes, bool) and 1 <= minutes <= MAX_MINUTES


class YoloState:
    """The in-memory on/off state. `on_end(state, reason, by)` is called exactly once per window that ends, reason
    "off" (turned off; `by` says who) or "expired" (its deadline passed), outside the lock."""

    def __init__(self, on_end=None, timers=True):
        self._lock = threading.Lock()
        self._state = None          # {"since", "until", "minutes", "by", "channel", "gen"}
        self._gen = 0
        self._timer = None
        self._timers = timers       # tests may drive expiry by calling sweep() themselves
        self.on_end = on_end

    def _ended_locked(self, now):
        s = self._state
        if s is not None and now >= s["until"]:
            self._state = None
            return s
        return None

    def sweep(self):
        """End the window if its deadline has passed (reporting it once). Returns the ended state or None."""
        with self._lock:
            ended = self._ended_locked(clock.now())
        if ended is not None and self.on_end:
            self.on_end(dict(ended), "expired", None)
        return ended

    def state(self):
        """A copy of the current window, or None when off. Ends (and reports) an expired one first."""
        self.sweep()
        with self._lock:
            return dict(self._state) if self._state else None

    def active(self):
        return self.state() is not None

    def remaining(self):
        s = self.state()
        return 0 if s is None else max(0, int(s["until"] - clock.now()))

    def enable(self, minutes, by, channel):
        """Turn it on for `minutes` from now (a fresh window even when it is already on). Raises ValueError for a
        duration outside 1..MAX_MINUTES. Returns (new state, the window it replaced or None)."""
        if not minutes_ok(minutes):
            raise ValueError(f"minutes must be a whole number from 1 to {MAX_MINUTES}")
        self.sweep()
        now = clock.now()
        with self._lock:
            prev = dict(self._state) if self._state else None
            self._gen += 1
            self._state = {"since": now, "until": now + minutes * 60, "minutes": minutes, "by": by,
                           "channel": channel, "gen": self._gen}
            st = dict(self._state)
            self._arm_locked(minutes * 60)
        return st, prev

    def disable(self, by):
        """Turn it off now. Returns the window that ended, or None when it was already off."""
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
        """The timer: end the window, or (the wall clock moved) wait again for what is left of it."""
        if self.sweep() is None:
            with self._lock:
                if self._state is not None:
                    self._timer = None
                    self._arm_locked(max(1.0, self._state["until"] - clock.now()))

    def stop(self):
        """Cancel the expiry timer (shutdown). The state is dropped with the process."""
        with self._lock:
            if self._timer is not None:
                self._timer.cancel()
                self._timer = None


def _hm(t):
    import time
    return time.strftime("%H:%M", time.localtime(t))


class YoloMixin:
    """The Broker side: turning it on and off, the audit and the notifications, and the approval itself."""

    def _init_yolo(self, timers=True):
        self.yolo = YoloState(on_end=self._yolo_ended, timers=timers)

    def yolo_state(self):
        return self.yolo.state()

    def yolo_enable(self, minutes, user, channel, peer=None, client_ip=None):
        """Turn YOLO mode on for `minutes` (1..MAX_MINUTES). Only the approval site calls this, after the human's
        SSO, CSRF and confirmation checks. Raises ValueError for a bad duration (audited as yolo_refused)."""
        try:
            st, prev = self.yolo.enable(minutes, user, channel)
        except ValueError:
            self.log("yolo_refused", reason="bad duration", minutes=str(minutes)[:12], channel=channel, user=user,
                     peer=peer, client_ip=client_ip)
            raise
        self.log("yolo_on", minutes=minutes, until=_iso(st["until"]), channel=channel, user=user, peer=peer,
                 client_ip=client_ip, **({"replaced_until": _iso(prev["until"])} if prev else {}))
        self._yolo_notify("yolo-on", "YOLO mode is ON",
                          f"Every request is approved without asking until {_hm(st['until'])} ({minutes} min), "
                          "whatever its risk. Turn it off on the approval site or in the Approver app.", st["until"])
        self._yolo_bump()
        return st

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
            actions=[], action_token=None,
            transport_actions={id(leaf): [] for leaf in notify_mod.leaves(self.notifier)})

        def send():
            try:
                self.notifier.send(n)
            except Exception:  # noqa: BLE001 -- the banner is on the site whatever a transport does
                self.log("yolo_notify_failed", warning="the YOLO mode notification could not be sent")
        self._notify_submit(send)

    def _yolo_take(self, req):
        """Called where a request would go to the human. While YOLO mode is on, approve it on the `yolo` channel
        instead and return True. False (the human is asked as usual) when it is off, for an EXCLUDED mode, or when
        the decision could not be taken (e.g. a remote command whose host check failed)."""
        st = self.yolo.state()
        if st is None:
            return False
        risk = req.risk["level"] if req.risk else None
        if req.mode in EXCLUDED:
            self.audit("yolo_skipped", req, reason=EXCLUDED[req.mode], yolo_until=_iso(st["until"]))
            return False
        kw = {}
        if req.mode == "session":
            kw["session_limits"] = None             # the limits it asked for: the approver may only shorten them
        if req.mode == "exec" and req.spec.get("host_state"):
            kw["exec_host"] = "once"                # run it, but never pin (or replace) a host key
        req._sent_to = []                           # no prompt went out: no transport is told it settled
        code, done = self.decide_via("yolo", req.id, "approve", "yolo", yolo=True, yolo_risk=risk,
                                     yolo_until=_iso(st["until"]), yolo_by=st["by"], **kw)
        if done is None:
            req._sent_to = None                     # it goes to the human after all: every transport, as usual
            self.audit("yolo_skipped", req, reason=f"the decision was refused ({code})",
                       yolo_until=_iso(st["until"]))
            return False
        with self.yolo._lock:
            if self.yolo._state is not None and self.yolo._state["gen"] == st["gen"]:
                self.yolo._state["approved"] = self.yolo._state.get("approved", 0) + 1
        self.audit("yolo_approved", req, yolo_risk=risk, yolo_until=_iso(st["until"]), yolo_by=st["by"])
        return True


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
      el.textContent=Math.floor(left/60)+':'+('0'+left%60).slice(-2);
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
    left = max(0, int(st["until"] - now))
    return f"{left // 60}:{left % 60:02d}"


def banner_html(st, csrf, now):
    """The loud banner every approval-site page shows while YOLO mode is on, with its countdown and an Off button."""
    if st is None:
        return ""
    return ("<div class=yolo-banner role=alert>"
            "<b>&#9888; YOLO MODE IS ON</b>"
            "<span>Every request is approved without asking, whatever its risk.</span>"
            f"<span>Ends in <span class=yolo-left data-yolo-until='{int(st['until'])}'>{_left(st, now)}</span></span>"
            "<form method=post action=/yolo/off>"
            f"<input type=hidden name=csrf value='{_esc(csrf)}'>"
            "<button type=submit>Turn YOLO mode off</button></form></div>")


def settings_card_html(st, csrf, now):
    """The Settings tab's YOLO mode card: the duration picker (it leads to the red confirmation) or the Off button."""
    head = ("<section class='card yolo-card' id=yolo><h2>YOLO mode</h2>"
            "<p class=muted>For a short time, approve <b>every</b> request without asking: any credential, any "
            "risk, any agent, root and remote commands included. Each one is still rated and recorded in the "
            f"audit log. At most {MAX_MINUTES} minutes; it ends by itself and on a broker restart.</p>")
    if st is not None:
        return (head + "<div class=yolo-row><b>On.</b> Ends in "
                f"<span class=yolo-left data-yolo-until='{int(st['until'])}'>{_left(st, now)}</span>"
                f" (turned on by {_esc(st['by'])})."
                "<form method=post action=/yolo/off>"
                f"<input type=hidden name=csrf value='{_esc(csrf)}'>"
                "<button class='btn deny' type=submit>Turn YOLO mode off</button></form></div></section>")
    opts = "".join(f"<option value={m}{' selected' if m == 15 else ''}>{m} minutes</option>" for m in CHOICES)
    return (head + "<form method=get action=/yolo class=yolo-row>"
            f"<select name=minutes aria-label='How long'>{opts}</select>"
            "<button class='btn deny' type=submit>Turn on YOLO mode&hellip;</button></form></section>")


def confirm_html(minutes, csrf, st, now):
    """The red confirmation step. Nothing is turned on until this form is posted with the box ticked."""
    excluded = "".join(f"<li>{_esc(m)}: {_esc(why)}</li>" for m, why in EXCLUDED.items())
    again = (f"<p><b>It is already on</b> (ends in {_left(st, now)}). Turning it on again starts a new "
             f"{minutes}-minute window from now.</p>") if st is not None else ""
    return ("<div class=yolo-confirm>"
            f"<h1>&#9888; Turn on YOLO mode for {minutes} minutes?</h1>"
            "<p><b>Every request any agent makes will be approved automatically, without asking you.</b> "
            "That means:</p><ul>"
            "<li>any credential can be used, sent to any of its allowed hosts, with any method;</li>"
            "<li>root (sudo) and remote (exec) commands run, including on hosts whose key changed (once, never pinned);</li>"
            "<li>SSH signatures, sessions and WebSocket messages are approved, even for clients and keys set to "
            "always ask;</li>"
            "<li>high-risk requests are approved too. The risk model still rates each one, but nothing is blocked.</li>"
            "</ul>"
            "<p>Still asked (they outlive YOLO mode or need you to type a value):</p>"
            f"<ul>{excluded}</ul>"
            f"<p>It ends by itself after {minutes} minutes, when you turn it off, or when the broker restarts. "
            "Every approval is recorded in the audit log, tagged yolo with its risk. "
            "You get one notification now and one when it ends.</p>" + again +
            "<form method=post action=/yolo/on>"
            f"<input type=hidden name=csrf value='{_esc(csrf)}'>"
            f"<input type=hidden name=minutes value='{minutes}'>"
            "<label><input type=checkbox name=confirm value=yes required> "
            "I understand: every request will be approved without asking me.</label>"
            "<div class=yolo-row><button class='btn deny' type=submit>Turn on YOLO mode</button>"
            "<a class=btn href=/settings>Cancel</a></div></form></div>")
