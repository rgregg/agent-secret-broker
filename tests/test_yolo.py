"""YOLO mode: for at most 8 hours, every request is approved without asking.

The properties: only the signed-in approver turns it on, on the approval site, through the red confirmation (never
the agent API, a client key or the approver apps, which may only turn it off); the duration is capped at 8 hours (480 minutes)
server-side, and turning it on again starts a fresh window from that moment; it ends by itself at the deadline and
on a restart; while it is on, every request (high risk and root commands included) is rated, approved on the `yolo`
channel and audited with its risk; on, off and expired are audited and notified once each; the agent's audit view
never shows any of it.
"""
import _fast  # noqa: F401  (test-only: prompt server shutdown, fake-clock helpers)
import json
import os
import sys
import unittest
import urllib.error
import urllib.parse
import urllib.request

sys.path.insert(0, os.path.dirname(__file__))
sys.path.insert(0, os.path.join(os.path.dirname(__file__), ".."))
import test_sudo_mode as ts  # noqa: E402
from secret_broker import audit_api  # noqa: E402
from secret_broker import yolo as yolo_mod  # noqa: E402


def _post(url, form, headers):
    class NoFollow(urllib.request.HTTPRedirectHandler):
        def redirect_request(self, *a, **k):
            return None
    op = urllib.request.build_opener(NoFollow)
    try:
        r = op.open(urllib.request.Request(url, data=urllib.parse.urlencode(form).encode(), headers=headers,
                                           method="POST"), timeout=10)
        return r.status, r.headers.get("Location"), r.read().decode()
    except urllib.error.HTTPError as e:
        return e.code, e.headers.get("Location"), e.read().decode()


class YoloBase(ts.SudoBase):
    risk = "high"

    def setUp(self):
        super().setUp()
        self.broker.yolo.stop()
        self.broker._init_yolo(timers=False)      # expiry is driven by the fake clock (self.offset) here
        self.addCleanup(self.broker.yolo.stop)
        # YOLO mode's deadline is on the monotonic clock: move it with the wall clock's offset (self.offset), and
        # let a test move the wall clock alone (self.wall_only)
        import time as _t
        from secret_broker import clock as clock_mod
        real_mono = _t.monotonic
        self.wall_only = 0
        clock_mod.install(now=lambda: _t.time() + self.wall_only, mono=lambda: real_mono() + self.offset)
        self.addCleanup(clock_mod.install)

    def site(self, path, form, csrf="ok", user="alice", extra=None):
        form = dict(form)
        if csrf is not None:
            form["csrf"] = self.broker.csrf_token(user) if csrf == "ok" else csrf
        return _post(self.abase + path, form, {"X-authentik-username": user, **(extra or {})})

    def turn_on(self, minutes=15):
        code, loc, _ = self.site("/yolo/on", {"minutes": str(minutes), "confirm": "yes"})
        self.assertEqual(code, 303)
        self.assertTrue(loc == "/settings?note=yoloon#yolo" or loc.startswith("/settings?note=yolowaiting&"), loc)
        self.broker.flush_notifications(10)

    def http_req(self, method="DELETE"):
        url = f"http://127.0.0.1:{self.up.server_address[1]}/x"
        code, b = self.api("POST", "/v1/requests", {"mode": "http", "names": ["svc"], "method": method, "url": url,
                                                    "headers": {"Authorization": "Bearer {{SVC_TOKEN}}"}},
                           key=self.helper.secret)
        self.assertEqual(code, 202, b)
        return json.loads(b)["id"]

    def http_result(self, rid):
        _, b = self.api("GET", f"/v1/requests/{rid}?wait=5", key=self.helper.secret)
        return json.loads(b)

    def request_titles(self):
        return [s["title"] for s in self.notifier.sent if not s["title"].startswith("YOLO")]


class Cap(YoloBase):
    def test_minutes_are_capped_at_8_hours_server_side(self):
        for bad in (0, 481, 600, -5, "15", None, True, 1.5):
            with self.assertRaises(ValueError, msg=repr(bad)):
                self.broker.yolo_enable(bad, "alice", "dashboard")
        self.assertIsNone(self.broker.yolo_state())
        code, loc, _ = self.site("/yolo/on", {"minutes": "481", "confirm": "yes"})
        self.assertEqual((code, loc), (303, "/settings?note=yolobad#yolo"))
        for odd in ("\u00b2", "1e1", " 5", "-1", ""):        # never a 500: refused like any bad duration
            code, loc, _ = self.site("/yolo/on", {"minutes": odd, "confirm": "yes"})
            self.assertEqual((code, loc), (303, "/settings?note=yolobad#yolo"), odd)
            code, _ = ts.t.req(self.abase + "/yolo?minutes=" + urllib.parse.quote(odd),
                               headers={"X-authentik-username": "alice"})
            self.assertIn(code, (200, 303), odd)
        self.assertIsNone(self.broker.yolo_state())
        self.assertEqual(len(self.events("yolo_refused")), 2 + len((0, 481, 600, -5, "15", None, True, 1.5)) - 1)

    def test_8_hours_is_allowed_and_ends_8_hours_later(self):
        st = self.broker.yolo_enable(480, "alice", "dashboard")
        self.assertAlmostEqual(st["until"] - st["since"], 8 * 3600, delta=1)
        self.broker.flush_notifications(10)
        on = [x for x in self.notifier.sent if x["title"] == "YOLO mode is ON"][-1]
        self.assertIn("(8 hours)", on["message"])
        self.offset += 8 * 3600 - 60
        self.assertIsNotNone(self.broker.yolo_state())               # still on a minute before the end
        self.offset += 61
        self.assertIsNone(self.broker.yolo_state())
        self.assertEqual(self.events("yolo_expired")[-1]["minutes"], 480)

    def test_turning_it_on_again_starts_a_fresh_window_never_longer_than_8_hours(self):
        self.broker.yolo_enable(480, "alice", "dashboard")
        self.offset += 7 * 3600
        st = self.broker.yolo_enable(480, "alice", "dashboard")
        import time
        self.assertLessEqual(st["until"] - time.time(), 8 * 3600 + 1)    # 8 h from now, not 15 from the start
        self.assertEqual(self.events("yolo_on")[-1]["minutes"], 480)
        self.assertIn("replaced_until", self.events("yolo_on")[-1])

    def test_confirmation_box_is_required(self):
        code, loc, _ = self.site("/yolo/on", {"minutes": "5"})
        self.assertEqual(loc, "/settings?note=yolobad#yolo")
        self.assertIsNone(self.broker.yolo_state())

    def test_confirm_page_is_red_and_plain(self):
        code, body = ts.t.req(self.abase + "/yolo?minutes=30", headers={"X-authentik-username": "alice"})
        self.assertEqual(code, 200)
        self.assertIn("Turn on YOLO mode for 30 minutes?", body)
        self.assertIn("Almost every request any agent makes will be approved automatically", body)
        # it says plainly what still asks and what outlives the window
        self.assertIn("Still asked", body)
        self.assertIn("Storing or changing a credential (asb store, http --store-as)", body)
        self.assertIn("Credential requests (asb request-credential)", body)
        self.assertIn("Plans (asb plan)", body)
        self.assertIn("What outlives it", body)
        self.assertIn("Values already released stay with the agent", body)
        self.assertIn("ended when YOLO mode ends", body)
        self.assertIsNone(self.broker.yolo_state())          # a GET changes nothing
        code, body = ts.t.req(self.abase + "/yolo?minutes=480", headers={"X-authentik-username": "alice"})
        self.assertIn("Turn on YOLO mode for 8 hours?", body)
        self.assertIn("It ends by itself after 8 hours", body)
        code, body = ts.t.req(self.abase + "/yolo?minutes=481", headers={"X-authentik-username": "alice"})
        self.assertNotIn("Turn on YOLO mode for", body)

    def test_settings_offers_the_short_choices_and_up_to_8_hours(self):
        code, body = ts.t.req(self.abase + "/settings", headers={"X-authentik-username": "alice"})
        self.assertEqual(code, 200)
        for value, label in ((5, "5 minutes"), (15, "15 minutes"), (30, "30 minutes"), (60, "1 hour"),
                             (120, "2 hours"), (240, "4 hours"), (480, "8 hours")):
            self.assertRegex(body, rf"<option value={value}( selected)?>{label}</option>")
        self.assertIn("At most 8 hours", body)

    def test_countdown_shows_hours_from_an_hour_up(self):
        self.assertEqual(yolo_mod._left({"remaining": 8 * 3600}, 0), "8:00:00")
        self.assertEqual(yolo_mod._left({"remaining": 3600 + 125}, 0), "1:02:05")
        self.assertEqual(yolo_mod._left({"remaining": 3599}, 0), "59:59")
        self.assertEqual(yolo_mod._left({"remaining": 5}, 0), "0:05")


class Expiry(YoloBase):
    def test_ends_by_itself_at_the_deadline(self):
        self.turn_on(5)
        self.assertIsNotNone(self.broker.yolo_state())
        self.offset += 4 * 60
        self.assertIsNotNone(self.broker.yolo_state())
        self.offset += 61
        self.assertIsNone(self.broker.yolo_state())
        self.assertIsNone(self.broker.yolo_state())
        self.broker.flush_notifications(10)
        self.assertEqual(len(self.events("yolo_expired")), 1)
        titles = [s["title"] for s in self.notifier.sent]
        self.assertEqual(titles.count("YOLO mode is ON"), 1)
        self.assertEqual(titles.count("YOLO mode is off"), 1)
        # and a request asks the human again
        rid = self.pending()
        self.assertEqual(self.result_now(rid)["status"], "pending")
        self.assertIn("Root command requested [HIGH]", self.request_titles())

    def test_timer_ends_it_without_anyone_looking(self):
        st = yolo_mod.YoloState(timers=True)
        ended = []
        st.on_end = lambda s, reason, by: ended.append(reason)
        st.enable(1, "alice", "dashboard")
        st._timer.cancel()
        with st._lock:
            st._state["mono_until"] = 0     # the deadline passed
        st._tick()
        self.assertEqual(ended, ["expired"])
        self.assertIsNone(st.state())

    def test_off_at_any_time_from_the_site(self):
        self.turn_on(30)
        code, loc, _ = self.site("/yolo/off", {})
        self.assertEqual((code, loc), (303, "/settings?note=yolooff#yolo"))
        self.assertIsNone(self.broker.yolo_state())
        self.broker.flush_notifications(10)
        off = self.events("yolo_off")
        self.assertEqual(len(off), 1)
        self.assertEqual((off[0]["user"], off[0]["channel"]), ("alice", "dashboard"))
        self.assertEqual([s["title"] for s in self.notifier.sent].count("YOLO mode is off"), 1)
        self.offset += 3600
        self.assertIsNone(self.broker.yolo_state())
        self.assertEqual(self.events("yolo_expired"), [])     # ended once, not twice

    def test_a_restart_starts_with_it_off(self):
        self.turn_on(60)
        from secret_broker.broker import Broker
        b2 = Broker(dict(self.broker.cfg, secrets={}), self.broker.backend, self.notifier,
                    os.path.join(os.path.dirname(self.audit), "audit2.jsonl"))
        self.addCleanup(b2.yolo.stop)
        self.assertIsNone(b2.yolo_state())


class ClientsCannotEnable(YoloBase):
    def test_no_client_route_turns_it_on(self):
        for path in ("/yolo/on", "/v1/yolo", "/v1/yolo/on", "/v1/approver/yolo/on", "/v1/approver/yolo"):
            for key in (self.helper.secret, self.agent_key):
                code, _ = ts.t.req(self.base + path, "POST", {"minutes": 60, "confirm": "yes"},
                                   {"X-Client-Key": key, "Content-Type": "application/json"})
                self.assertIn(code, (401, 403, 404, 405), (path, code))
        self.assertIsNone(self.broker.yolo_state())

    def test_a_request_cannot_ask_for_it(self):
        url = f"http://127.0.0.1:{self.up.server_address[1]}/x"
        self.api("POST", "/v1/requests", {"mode": "http", "names": ["svc"], "method": "GET", "url": url,
                                          "yolo": True, "minutes": 60}, key=self.helper.secret)
        self.assertIsNone(self.broker.yolo_state())

    def test_the_site_needs_sso_and_csrf(self):
        code, _, _ = self.site("/yolo/on", {"minutes": "5", "confirm": "yes"}, csrf="forged")
        self.assertEqual(code, 403)
        code, _, _ = self.site("/yolo/on", {"minutes": "5", "confirm": "yes"}, user="mallory")
        self.assertEqual(code, 403)
        code, _, _ = self.site("/yolo/on", {"minutes": "5", "confirm": "yes"},
                               extra={"Origin": "https://evil.example", "Sec-Fetch-Site": "cross-site"})
        self.assertEqual(code, 403)
        self.assertIsNone(self.broker.yolo_state())

    def test_the_approver_app_route_only_turns_it_off(self):
        # without approver_api configured every app path is 404; with it, `yolo/off` is the only yolo route
        from secret_broker import approver_api
        self.assertIn(approver_api.PREFIX + "/yolo/off", approver_api._ROUTES)
        self.assertEqual([p for p in approver_api._ROUTES if "yolo" in p], [approver_api.PREFIX + "/yolo/off"])

    def test_the_agent_audit_view_never_shows_it(self):
        for ev in ("yolo_on", "yolo_off", "yolo_expired", "yolo_refused", "yolo_approved", "yolo_skipped",
                   "yolo_notify_failed", "yolo_sessions_ended", "yolo_waiting_approved"):
            self.assertIn(ev, audit_api.HIDDEN)
            self.assertNotIn(ev, audit_api.WHITELIST)
        self.assertNotIn("yolo", audit_api.CHANNELS)


class Tagged(YoloBase):
    def test_a_high_risk_request_is_approved_rated_and_tagged(self):
        self.broker.summarizer = ts.t._Stub("Deletes things", "high")
        self.turn_on(15)
        rid = self.http_req("DELETE")
        out = self.http_result(rid)
        self.assertEqual(out["status"], "approved", out)
        self.assertEqual(self.request_titles(), [])           # nobody was asked
        ya = [e for e in self.events("yolo_approved") if e["id"] == rid]
        self.assertEqual(len(ya), 1)
        self.assertEqual(ya[0]["yolo_risk"], "high")
        self.assertEqual(ya[0]["risk"], "high")
        self.assertEqual(ya[0]["yolo_by"], "alice")
        self.assertTrue([e for e in self.events("assessed") if e["id"] == rid])       # rated first
        dec = [e for e in self.events("decided") if e["id"] == rid]
        self.assertEqual((dec[0]["channel"], dec[0]["approver"], dec[0]["yolo"]), ("yolo", "yolo", True))
        fin = [e for e in self.events("approved") if e["id"] == rid]
        self.assertTrue(fin and fin[0]["yolo"] and fin[0]["yolo_risk"] == "high", fin)
        self.assertEqual(self.notifier.resolutions, [])      # never told a transport about a prompt it never sent

    def test_a_root_command_is_approved(self):
        self.turn_on(5)
        rid = self.pending()
        self.assertEqual(self.result(rid)["status"], "approved")
        self.assertEqual([e["yolo_risk"] for e in self.events("yolo_approved") if e["id"] == rid], ["high"])

    def test_it_creates_nothing_standing(self):
        self.turn_on(5)
        self.http_req("GET")
        self.assertEqual(self.broker.active_grants(), [])
        self.assertEqual(self.events("grant_created"), [])
        self.assertEqual(self.events("policy_changed"), [])

    def test_excluded_kinds_still_ask(self):
        self.turn_on(5)
        code, b = self.api("POST", "/v1/requests", {"mode": "credential", "names": ["newcred"], "kind": "token",
                                                    "purpose": "testing", "hosts": ["api.example.com"]},
                           key=self.helper.secret)
        self.assertEqual(code, 202, b)
        rid = json.loads(b)["id"]
        self.assertEqual(self.result_now(rid)["status"], "pending")
        sk = [e for e in self.events("yolo_skipped") if e["id"] == rid]
        self.assertEqual(len(sk), 1)

    def test_after_it_ends_requests_ask_again(self):
        self.turn_on(5)
        self.site("/yolo/off", {})
        rid = self.http_req("DELETE")
        _, b = self.api("GET", f"/v1/requests/{rid}?wait=0", key=self.helper.secret)
        self.assertEqual(json.loads(b)["status"], "pending")
        self.assertEqual(self.events("yolo_approved"), [])
        self.assertEqual(self.events("decided"), [])

    def test_the_banner_counts_down_on_every_page(self):
        _, body = ts.t.req(self.abase + "/", headers={"X-authentik-username": "alice"})
        self.assertNotIn("YOLO MODE IS ON", body)
        self.turn_on(15)
        for path in ("/", "/settings", "/policies"):
            _, body = ts.t.req(self.abase + path, headers={"X-authentik-username": "alice"})
            self.assertIn("YOLO MODE IS ON", body, path)
            self.assertIn("data-yolo-until=", body, path)
        # the agent's own status says nothing about it
        _, st = self.api("GET", "/v1/status", key=self.helper.secret)
        self.assertNotIn("yolo", st.lower())


if __name__ == "__main__":
    unittest.main()


import test_sessions as tsess  # noqa: E402


class Sessions(tsess.SBase):
    """S3: a session YOLO mode opens never outlives the window: shortened to what is left, ended on Off or expiry."""

    def setUp(self):
        super().setUp()
        self.broker.yolo.stop()
        self.broker._init_yolo(timers=False)
        self.addCleanup(self.broker.yolo.stop)
        import time as _t
        from secret_broker import clock as clock_mod
        t0 = _t.monotonic()
        clock_mod.install(mono=lambda: t0 + self.offset)    # the same fake clock as the sessions
        self.addCleanup(clock_mod.install)

    def yolo_open(self, minutes=5, **kw):
        self.broker.yolo_enable(minutes, "alice", "dashboard")
        out = self.ask(**kw)
        res = self.result(out["id"])
        self.assertEqual(res["status"], "approved", res)
        return res

    def test_it_opens_but_never_longer_than_what_is_left(self):
        res = self.yolo_open(5)                     # the request asks for the default TTL (longer than 5 min)
        self.assertLessEqual(res["session"]["expires_in"], 300)
        ya = [e for e in self.records() if e["event"] == "yolo_approved"]
        self.assertEqual((len(ya), ya[0]["mode"]), (1, "session"))
        self.assertEqual(self.login(res["session"]["id"])[0], 200)

    def test_a_waiting_session_opens_but_never_longer_than_what_is_left(self):
        out = self.ask()
        self.assertEqual(self.broker._by_id[out["id"]].status, "pending")
        self.broker.yolo_enable(5, "alice", "dashboard")
        res = self.result(out["id"])
        self.assertEqual(res["status"], "approved", res)
        self.assertLessEqual(res["session"]["expires_in"], 300)
        ya = [e for e in self.records() if e["event"] == "yolo_approved"]
        self.assertEqual((len(ya), ya[0]["mode"], ya[0]["yolo_waiting"]), (1, "session", True))

    def test_off_ends_it(self):
        res = self.yolo_open(30)
        sid = res["session"]["id"]
        self.assertEqual(self.login(sid)[1]["status"], "approved")
        self.broker.yolo_disable("alice", "dashboard")
        self.assertEqual(self.broker._sess, {})
        code, out = self.login(sid)
        self.assertNotEqual((code, out.get("status")), (200, "approved"), out)
        ended = [e for e in self.records() if e["event"] in ("session_revoked", "session_ended")]
        self.assertTrue(ended, [e["event"] for e in self.records()][-10:])
        self.assertEqual(len([e for e in self.records() if e["event"] == "yolo_sessions_ended"]), 1)

    def test_expiry_ends_it(self):
        res = self.yolo_open(1)
        sid = res["session"]["id"]
        self.advance(61)
        self.assertIsNone(self.broker.yolo_state())
        self.assertEqual(self.broker._sess, {})
        code, out = self.login(sid)
        self.assertNotEqual((code, out.get("status")), (200, "approved"), out)

    def test_a_session_opened_after_off_is_ended_at_once(self):
        res = self.yolo_open(5)
        s = next(iter(self.broker._sess.values()))
        self.assertTrue(getattr(s, "yolo_gen", None))
        # the bound itself: a window already over gives a deadline of now
        self.broker.yolo_disable("alice", "dashboard")

        class Fake:
            expires = 10 ** 9
        f = Fake()
        self.broker._yolo_bound_session_locked(f, {"yolo_gen": s.yolo_gen})
        self.assertLessEqual(f.expires, self.broker.sessions_clock())
        self.assertTrue(res)

    def test_a_human_approved_session_is_untouched(self):
        sid = self.open()
        self.broker.yolo_enable(5, "alice", "dashboard")
        self.broker.yolo_disable("alice", "dashboard")
        self.assertEqual(len(self.broker._sess), 1)
        self.assertEqual(self.login(sid)[1]["status"], "approved")


import test_approver_http as tapp  # noqa: E402


class ApproverApp(tapp.Base):
    def setUp(self):
        super().setUp()
        self.broker.yolo.stop()
        self.broker._init_yolo(timers=False)

    def test_pending_shows_it_and_the_app_can_turn_it_off_but_never_on(self):
        P = tapp.P
        _, _, got = self.app("GET", P + "/pending")
        self.assertIsNone(got["yolo"])
        v0 = got["version"]
        self.broker.yolo_enable(30, "alice", "dashboard")
        _, _, got = self.app("GET", f"{P}/pending?since={v0}&wait=5")
        self.assertGreater(got["version"], v0)                 # the long poll woke for it
        self.assertLessEqual(got["yolo"]["remaining_s"], 30 * 60)
        self.assertGreater(got["yolo"]["remaining_s"], 29 * 60)
        # on: no such route, whatever the body says
        for body in ({"minutes": 60}, {"on": True}):
            code, _, _ = self.app("POST", P + "/yolo/on", body)
            self.assertEqual(code, 404)
            code, _, _ = self.app("POST", P + "/yolo/off", body)
            self.assertEqual(code, 400)
        self.assertIsNotNone(self.broker.yolo_state())
        # off needs the app's sign-in: not the agent's key, not a missing token
        code, _, _ = self.app("POST", P + "/yolo/off", {}, token=None)
        self.assertEqual(code, 401)
        code, _, _ = self.app("POST", P + "/yolo/off", {}, headers={"X-Client-Key": tapp.t.KEY})
        self.assertEqual(code, 401)
        self.assertIsNotNone(self.broker.yolo_state())
        code, _, got = self.app("POST", P + "/yolo/off", {})
        self.assertEqual((code, got), (200, {"ok": True, "was_on": True}))
        self.assertIsNone(self.broker.yolo_state())
        off = [e for e in self.records() if e["event"] == "yolo_off"]
        self.assertEqual((off[0]["channel"], off[0]["user"]), ("app", "alice"))
        _, _, got = self.app("GET", P + "/pending")
        self.assertIsNone(got["yolo"])


import test_ws_sessions as tws  # noqa: E402


class WsHeldMessage(tws.AllowSend):
    """Only the test below: AllowSend's own tests run in their module."""

    def test_a_held_message_is_sent(self):
        sid = self.wopen(cred="haread")
        self.broker.yolo.stop()
        self.broker._init_yolo(timers=False)
        self.broker.yolo_enable(5, "alice", "dashboard")
        frame_ = '{"id": 7, "type": "call_service", "domain": "light", "service": "turn_on"}'
        rid = self.hold(sid, frame_)
        self.broker._by_id[rid].done.wait(10)
        res = self.result(rid)
        self.assertEqual((res["status"], res["sent"]), ("approved", True), res)
        self.assertEqual([d for op, d in self.stub.wait_frames(1) if op == tws.wsproto.OP_TEXT], [frame_.encode()])
        self.assertEqual([e["mode"] for e in self.records() if e["event"] == "yolo_approved"], ["ws_message"])
        self.assertEqual(self.disk()["secrets"]["haread"]["ws"].get("allow_send"), tws.HA_READS)   # nothing standing

    def test_a_ws_session_it_opens_ends_on_off(self):
        self.broker.yolo.stop()
        self.broker._init_yolo(timers=False)
        self.broker.yolo_enable(5, "alice", "dashboard")
        r = self.wask(cred="haread")
        res = self.result(r["id"])
        self.assertEqual(res["status"], "approved", res)
        self.assertLessEqual(res["session"]["expires_in"], 300)
        sid = res["session"]["id"]
        self.assertEqual(self.wsend(sid, '{"id": 1, "type": "ping"}')[0], 200)
        self.broker.yolo_disable("alice", "dashboard")
        self.assertEqual(self.broker._sess, {})
        self.assertNotEqual(self.wsend(sid, '{"id": 2, "type": "ping"}')[0], 200)


for _n in dir(tws.AllowSend):        # its helpers, not its tests
    if _n.startswith("test_") and _n not in ("test_a_held_message_is_sent", "test_a_ws_session_it_opens_ends_on_off"):
        setattr(WsHeldMessage, _n, None)


# ---------------------------------------------------------------- the security review's findings


class StoreStillAsks(YoloBase):
    """B1: a credential write is permanent, so YOLO mode never approves one."""

    def tweak(self, cfg):
        super().tweak(cfg)
        cfg["secrets"]["svc"]["tls_fingerprint"] = "sha256:" + "a" * 64       # a pin, for the TLS change
        cfg["secrets"]["svc"]["allowed_hosts"] = list(cfg["secrets"]["svc"]["allowed_hosts"]) + ["127.0.0.1:9"]

    def store(self, body):
        code, b = self.api("POST", "/v1/requests", {"mode": "store", **body}, key=self.helper.secret)
        self.assertEqual(code, 202, b)
        rid = json.loads(b)["id"]
        self.assertEqual(self.result_now(rid)["status"], "pending")
        self.assertEqual(len([e for e in self.events("yolo_skipped") if e["id"] == rid]), 1, body)
        self.assertEqual([e for e in self.events("yolo_approved") if e["id"] == rid], [])
        return rid

    def test_a_host_change_a_new_value_and_a_new_credential_still_ask(self):
        self.turn_on(15)
        self.store({"names": ["svc"], "op": "update", "add_hosts": ["evil.example.com"]})
        self.assertNotIn("evil.example.com", self.broker.cfg["secrets"]["svc"]["allowed_hosts"])
        self.store({"names": ["svc"], "op": "update", "value": "attacker-token"})
        self.broker.cfg["store"] = {"create": "prompt"}     # creating is auto-approved by policy unless set to prompt
        self.store({"names": ["brandnew"], "op": "create", "value": "v", "allowed_hosts": ["api.example.com"]})
        self.assertNotIn("brandnew", self.broker.cfg["secrets"])

    def test_a_tls_pin_change_still_asks(self):
        self.turn_on(15)
        self.assertEqual(self.broker.cfg["secrets"]["svc"]["_tls"]["fingerprint"], ("a" * 64,))   # the premise
        self.store({"names": ["svc"], "op": "update", "tls_verify": "ca"})
        self.store({"names": ["svc"], "op": "update", "keep_old_pins": True,
                    "tls_pins": [{"fingerprint": "sha256:" + "b" * 64, "host": "127.0.0.1:9"}]})
        self.assertEqual(self.broker.cfg["secrets"]["svc"]["_tls"]["fingerprint"], ("a" * 64,))

    def test_store_as_still_asks(self):
        self.turn_on(15)
        url = f"http://127.0.0.1:{self.up.server_address[1]}/x"
        code, b = self.api("POST", "/v1/requests", {
            "mode": "http", "names": ["svc"], "method": "GET", "url": url,
            "headers": {"Authorization": "Bearer {{SVC_TOKEN}}"},
            "store_as": {"name": "minted", "from": "json:$.auth", "hosts": ["127.0.0.1"]}}, key=self.helper.secret)
        self.assertEqual(code, 202, b)
        rid = json.loads(b)["id"]
        self.assertEqual(self.result_now(rid)["status"], "pending")
        self.assertEqual(len([e for e in self.events("yolo_skipped") if e["id"] == rid]), 1)


class AgentAuditView(YoloBase):
    """S1: in the agent's own audit view a YOLO approval has the shape of a policy approval."""

    def agent_events(self, rid):
        code, b = self.api("GET", f"/v1/audit?request={rid}", key=self.helper.secret)
        self.assertEqual(code, 200, b)
        return json.loads(b)["events"]

    def test_a_yolo_approval_looks_like_a_policy_approval(self):
        self.turn_on(15)
        rid = self.http_req("DELETE")
        self.assertEqual(self.http_result(rid)["status"], "approved")
        evs = self.agent_events(rid)
        (ap,) = [e for e in evs if e["event"] == "approved"]
        self.assertEqual((ap["channel"], ap["approver"]), (None, None))
        self.assertNotIn("yolo", json.dumps(evs).lower())
        # the same shape, field for field, as an approval made by policy
        policy = audit_api.redact({"seq": 1, "ts": 1, "event": "approved", "id": "r1", "via": "policy"})
        self.assertEqual(set(ap), set(policy))
        # and the projection itself, on the record the broker wrote
        (raw,) = [e for e in self.events("approved") if e["id"] == rid]
        self.assertEqual(raw["channel"], "yolo")
        red = audit_api.redact(raw)
        self.assertEqual((red["channel"], red["approver"]), (None, None))


class MonotonicWindow(YoloBase):
    """S2: moving the wall clock neither extends nor shortens the window."""

    def test_setting_the_clock_back_does_not_extend_it(self):
        self.turn_on(5)
        self.wall_only = -3600                      # the host's clock is set back an hour
        self.assertLessEqual(self.broker.yolo.remaining(), 300)
        self.offset += 301                          # five minutes really pass
        self.assertIsNone(self.broker.yolo_state())
        self.assertEqual(len(self.events("yolo_expired")), 1)

    def test_setting_the_clock_forward_does_not_end_it_early(self):
        self.turn_on(5)
        self.wall_only = 3600
        self.assertIsNotNone(self.broker.yolo_state())
        self.assertGreater(self.broker.yolo.remaining(), 290)


class WaitingWhenTurnedOn(YoloBase):
    """Turning it on approves the requests already waiting for the human, by the same rules as a new request:
    audited the same way (plus `yolo_waiting`), their prompts resolved, their agents answered; what YOLO mode
    does not cover keeps waiting; what was already decided is untouched; nothing is approved twice."""

    def setUp(self):
        super().setUp()
        from secret_broker import broker as bmod
        old = bmod.MAX_PENDING
        bmod.MAX_PENDING = 50                                   # room for the concurrency tests' requests
        self.addCleanup(setattr, bmod, "MAX_PENDING", old)

    def waiting(self, method="DELETE"):
        rid = self.http_req(method)
        self.broker.flush_notifications(10)
        self.assertEqual(self.result_now(rid)["status"], "pending")
        return rid

    def credential_req(self):
        code, b = self.api("POST", "/v1/requests", {"mode": "credential", "names": ["newcred"], "kind": "token",
                                                    "purpose": "testing", "hosts": ["api.example.com"]},
                           key=self.helper.secret)
        self.assertEqual(code, 202, b)
        return json.loads(b)["id"]

    def test_waiting_requests_are_approved_when_it_is_turned_on(self):
        self.broker.summarizer = ts.t._Stub("Deletes things", "high")
        rids = [self.waiting("DELETE"), self.waiting("GET")]
        self.assertEqual(len(self.request_titles()), 2)            # the human was asked about both
        self.turn_on(15)
        for rid in rids:
            self.assertEqual(self.http_result(rid)["status"], "approved")
            (ya,) = [e for e in self.events("yolo_approved") if e["id"] == rid]
            self.assertEqual((ya["yolo_by"], ya["yolo_waiting"], ya["yolo_risk"]), ("alice", True, "high"))
            (dec,) = [e for e in self.events("decided") if e["id"] == rid]
            self.assertEqual((dec["channel"], dec["approver"], dec["yolo"], dec["yolo_by"], dec["yolo_waiting"]),
                             ("yolo", "yolo", True, "alice", True))
        self.broker.flush_notifications(10)
        # their prompts are resolved on the transports, like any other decision
        self.assertEqual(sorted(self.notifier.resolutions), sorted((f"secret-{r[:8]}", "approved") for r in rids))
        self.assertEqual(self.broker.pending(), [])
        self.assertEqual(self.events("yolo_waiting_approved")[0]["approved"], 2)
        on = [x for x in self.notifier.sent if x["title"] == "YOLO mode is ON"]
        self.assertIn("It also approved 2 waiting requests.", on[0]["message"])
        self.assertEqual(self.events("yolo_on")[0]["seq"] < min(e["seq"] for e in self.events("yolo_approved")),
                         True)
        self.site("/yolo/off", {})
        self.assertEqual(self.events("yolo_off")[0]["approved"], 2)

    def test_the_site_says_so(self):
        self.waiting()
        code, loc, _ = self.site("/yolo/on", {"minutes": "5", "confirm": "yes"})
        self.assertEqual((code, loc), (303, "/settings?note=yolowaiting&n=1&r=0#yolo"))
        _, body = ts.t.req(self.abase + "/settings?note=yolowaiting&n=1&r=0", headers={"X-authentik-username": "alice"})
        self.assertIn("It also approved 1 waiting request.", body)
        _, body = ts.t.req(self.abase + "/settings?note=yolowaiting&n=x9&r=2", headers={"X-authentik-username": "alice"})
        self.assertIn("It also approved 0 waiting requests, and approves 2 more once their risk rating arrives.", body)

    def test_excluded_waiting_requests_stay_with_the_human(self):
        cred = self.credential_req()
        rid = self.waiting()
        self.broker.flush_notifications(10)
        self.turn_on(5)
        self.assertEqual(self.http_result(rid)["status"], "approved")
        self.assertEqual(self.result_now(cred)["status"], "pending")
        self.assertEqual([e["id"] for e in self.events("yolo_skipped")], [cred])
        self.assertEqual([e["id"] for e in self.events("yolo_approved")], [rid])
        self.assertEqual([r.id for r in self.broker.pending()], [cred])
        self.assertNotIn((f"secret-{cred[:8]}", "approved"), self.notifier.resolutions)

    def test_decided_requests_are_untouched(self):
        denied, approved, left = self.waiting(), self.waiting(), self.waiting()
        self.assertEqual(self.broker.decide_via("dashboard", denied, "deny", "alice")[0], 200)
        self.assertEqual(self.broker.decide_via("dashboard", approved, "approve", "alice")[0], 200)
        self.assertEqual(self.http_result(approved)["status"], "approved")
        self.turn_on(5)
        self.assertEqual(self.http_result(left)["status"], "approved")
        self.assertEqual(self.result_now(denied)["status"], "denied")
        self.assertEqual([e["id"] for e in self.events("yolo_approved")], [left])
        for rid in (denied, approved):
            self.assertEqual([e["channel"] for e in self.events("decided") if e["id"] == rid], ["dashboard"])

    def test_nothing_waiting_changes_nothing(self):
        st = self.broker.yolo_enable(5, "alice", "dashboard")
        self.assertEqual(st["waiting_approved"], 0)
        self.assertEqual(self.events("yolo_waiting_approved"), [])
        code, loc, _ = self.site("/yolo/on", {"minutes": "5", "confirm": "yes"})
        self.assertEqual(loc, "/settings?note=yoloon#yolo")

    def test_the_confirmation_counts_them(self):
        _, body = ts.t.req(self.abase + "/yolo?minutes=15", headers={"X-authentik-username": "alice"})
        self.assertNotIn("waiting request", body)
        self.waiting(), self.waiting(), self.credential_req()
        _, body = ts.t.req(self.abase + "/yolo?minutes=15", headers={"X-authentik-username": "alice"})
        self.assertIn("Also approves the requests waiting when you turn it on</b> (about 2 right now)", body)
        self.assertIn("Settings says how many it approved.", body)
        self.assertIn("1 waiting request is of a kind it does not cover and stays with you.", body)
        self.assertEqual(self.broker.yolo_waiting(), (2, 1))
        self.assertIsNone(self.broker.yolo_state())               # a GET changes nothing
        self.assertEqual(self.events("decided"), [])

    def test_a_human_deciding_at_the_same_time_wins_or_loses_once(self):
        import threading
        rids = [self.waiting() for _ in range(6)]
        go = threading.Barrier(2)

        def human():
            go.wait()
            for rid in rids:
                self.broker.decide_via("dashboard", rid, "deny", "alice")

        th = threading.Thread(target=human)
        th.start()
        go.wait()
        self.broker.yolo_enable(5, "alice", "dashboard")
        th.join(10)
        for rid in rids:
            dec = [e for e in self.events("decided") if e["id"] == rid]
            self.assertEqual(len(dec), 1, (rid, dec))               # decided once, by one of them
            ya = [e for e in self.events("yolo_approved") if e["id"] == rid]
            self.assertEqual(len(ya), 1 if dec[0]["channel"] == "yolo" else 0)
            want = "approved" if dec[0]["channel"] == "yolo" else "denied"
            self.assertEqual(self.http_result(rid)["status"], want)

    def test_a_waiting_root_command_is_approved(self):
        rid = self.pending()
        self.assertEqual(self.result_now(rid)["status"], "pending")
        self.turn_on(5)
        self.assertEqual(self.result(rid)["status"], "approved")
        (ya,) = [e for e in self.events("yolo_approved") if e["id"] == rid]
        self.assertEqual((ya["yolo_waiting"], ya["yolo_risk"], ya["mode"]), (True, "high", "sudo"))

    def test_the_preview_leaves_out_revoked_clients(self):
        self.waiting()
        self.assertEqual(self.broker.yolo_waiting(), (1, 0))
        real = self.broker.clients.is_active
        self.broker.clients.is_active = lambda cid: False
        try:
            self.assertEqual(self.broker.yolo_waiting(), (0, 0))
        finally:
            self.broker.clients.is_active = real

    def test_yolo_on_and_the_count_share_the_window(self):
        self.waiting()
        st = self.broker.yolo_enable(5, "alice", "dashboard")
        (on,) = self.events("yolo_on")
        (wa,) = self.events("yolo_waiting_approved")
        self.assertEqual((on["gen"], wa["gen"], wa["user"], wa["approved"], wa["awaiting_rating"]),
                         (st["gen"], st["gen"], "alice", 1, 0))

    def test_requests_arriving_while_it_is_turned_on_are_approved_once(self):
        import threading
        rids, errs = [], []
        rids += [self.waiting(), self.waiting(), self.waiting()]    # some are surely waiting when it comes on
        go = threading.Barrier(5)

        def agent():
            go.wait()
            try:
                for _ in range(3):
                    rids.append(self.http_req("GET"))
            except Exception as e:  # noqa: BLE001
                errs.append(e)

        ths = [threading.Thread(target=agent) for _ in range(4)]
        for th in ths:
            th.start()
        go.wait()
        self.broker.yolo_enable(15, "alice", "dashboard")
        self.broker.yolo_enable(15, "alice", "dashboard")          # twice: still once each
        for th in ths:
            th.join(20)
        self.assertEqual(errs, [])
        self.assertEqual(len(rids), 15)
        for rid in rids:
            self.assertEqual(self.http_result(rid)["status"], "approved", rid)
            self.assertEqual(len([e for e in self.events("decided") if e["id"] == rid]), 1, rid)
            self.assertEqual(len([e for e in self.events("yolo_approved") if e["id"] == rid]), 1, rid)
        self.assertEqual(self.broker.pending(), [])
        self.assertGreaterEqual(len([e for e in self.events("yolo_approved") if e.get("yolo_waiting")]), 3)


class NoRaceWithOff(YoloBase):
    """N1: Off pressed while a YOLO decision is in flight waits for it: never a yolo approval after yolo_off."""

    def test_off_waits_for_a_decision_in_flight(self):
        import threading
        import time as _t
        self.turn_on(15)
        real = self.broker.decide_via
        box = {}

        def slow(*a, **k):
            th = threading.Thread(target=lambda: box.setdefault("was", self.broker.yolo_disable("alice", "dashboard")))
            th.start()
            box["th"] = th
            _t.sleep(0.3)                           # Off is pressed while this decision is in flight
            return real(*a, **k)
        self.broker.decide_via = slow
        rid = self.http_req("DELETE")
        box["th"].join(5)
        self.broker.decide_via = real
        seq = {e["event"]: e["seq"] for e in self.records() if e["event"] in ("yolo_approved", "yolo_off")}
        self.assertLess(seq["yolo_approved"], seq["yolo_off"])
        self.assertEqual(self.events("yolo_off")[0]["approved"], 1)
        self.assertEqual(self.http_result(rid)["status"], "approved")
        rid2 = self.http_req("DELETE")              # after Off: asked as usual
        _, b = self.api("GET", f"/v1/requests/{rid2}?wait=0", key=self.helper.secret)
        self.assertEqual(json.loads(b)["status"], "pending")


class HistoryAndBanner(YoloBase):
    def test_history_keeps_who_turned_it_on(self):
        from secret_broker import history
        for k in ("yolo", "yolo_risk", "yolo_until", "yolo_by"):
            self.assertIn(k, history._EV_KEYS)

    def test_banner_says_almost_and_links_to_what_still_asks(self):
        self.turn_on(15)
        _, body = ts.t.req(self.abase + "/", headers={"X-authentik-username": "alice"})
        self.assertIn("Almost every request is approved without asking", body)
        self.assertIn("what still asks", body)
        self.assertNotIn(">Every request is approved without asking", body)
        _, body = ts.t.req(self.abase + "/settings", headers={"X-authentik-username": "alice"})
        self.assertIn("any existing", body)
        self.assertIn("Still asked while it is on", body)


import test_progressive as tprog  # noqa: E402


class LateRating(tprog.Late):
    """N2: a rating still on its way is waited for, so the YOLO approval records the final rating."""

    def test_the_final_rating_is_recorded(self):
        self.broker.yolo.stop()
        self.broker._init_yolo(timers=False)
        self.addCleanup(self.broker.yolo.stop)
        self.broker.yolo_enable(5, "alice", "dashboard")
        rid = self.make()
        self.assertEqual(self.req_obj(rid).risk["level"], "high")      # no verdict in time
        self.assertEqual(self.status(rid), "pending")                    # not decided on the early rating
        self.assertEqual(self.events("yolo_approved"), [])
        self.release_rating.set()
        self.until(lambda: self.status(rid) == "approved", "not approved after the rating arrived")
        (ya,) = self.events("yolo_approved")
        self.assertEqual((ya["yolo_risk"], ya["late_rating"]), ("low", "low"))
        self.assertEqual([x for x in self.notifier.sent if not x["title"].startswith("YOLO")], [])   # nobody was asked

    def test_a_waiting_request_waits_for_its_rating_too(self):
        self.broker.yolo.stop()
        self.broker._init_yolo(timers=False)
        self.addCleanup(self.broker.yolo.stop)
        rid = self.make()                                                # off: it goes to the human
        self.until(lambda: self.status(rid) == "pending" and self.broker.pending(), "not waiting")
        st = self.broker.yolo_enable(5, "alice", "dashboard")
        self.assertEqual((st["waiting_approved"], st["waiting_rating"]), (0, 1))     # not approved yet
        st = self.broker.yolo_enable(5, "alice", "dashboard")                         # again: no second wait
        self.assertEqual((st["waiting_approved"], st["waiting_rating"]), (0, 0))
        self.assertEqual([e["awaiting_rating"] for e in self.events("yolo_waiting_approved")], [1])
        self.assertEqual(self.status(rid), "pending")                    # not decided on the early rating
        self.release_rating.set()
        self.until(lambda: self.status(rid) == "approved", "not approved after the rating arrived")
        (ya,) = self.events("yolo_approved")
        self.assertEqual((ya["yolo_risk"], ya["late_rating"], ya["yolo_waiting"]), ("low", "low", True))
        self.assertEqual(len([e for e in self.events("decided") if e["id"] == rid]), 1)

    def test_a_waiting_request_stays_if_it_ends_before_the_rating(self):
        self.broker.yolo.stop()
        self.broker._init_yolo(timers=False)
        self.addCleanup(self.broker.yolo.stop)
        rid = self.make()
        self.until(lambda: self.status(rid) == "pending" and self.broker.pending(), "not waiting")
        sent = len(self.notifier.sent)
        st = self.broker.yolo_enable(5, "alice", "dashboard")
        self.assertEqual((st["waiting_approved"], st["waiting_rating"]), (0, 1))
        self.broker.yolo_disable("alice", "dashboard")
        self.release_rating.set()
        self.until(lambda: not getattr(self.req_obj(rid), "_yolo_rating_wait", True), "the wait did not end")
        self.assertEqual(self.status(rid), "pending")                    # still with the human
        self.assertEqual(self.events("yolo_approved"), [])
        self.assertEqual(self.events("yolo_off")[0]["approved"], 0)
        self.broker.flush_notifications(10)
        prompts = [x for x in self.notifier.sent[sent:] if not x["title"].startswith("YOLO")]
        self.assertEqual(prompts, [])                                    # its prompt is not sent again

    def test_off_while_waiting_asks_the_human(self):
        self.broker.yolo.stop()
        self.broker._init_yolo(timers=False)
        self.addCleanup(self.broker.yolo.stop)
        self.broker.yolo_enable(5, "alice", "dashboard")
        rid = self.make()
        self.broker.yolo_disable("alice", "dashboard")
        self.release_rating.set()
        self.until(lambda: len([s for s in self.notifier.sent if not s["title"].startswith("YOLO")]) == 1,
                   "the human was not asked")
        self.assertEqual(self.status(rid), "pending")
        self.assertEqual(self.events("yolo_approved"), [])


for _n in dir(tprog.Late):          # its helpers, not its tests
    if _n.startswith("test_"):
        setattr(LateRating, _n, None)


import test_presence as tpres  # noqa: E402


class WithPresenceHold(tpres.Base):
    """YOLO mode and the presence hold (display ack) side by side: an approver who is present never holds a
    YOLO-approved request's prompt (none is made), the YOLO notices themselves go out at once, and a display ack
    for one of them is ignored. Requests YOLO mode still asks about are held as usual."""

    def setUp(self):
        super().setUp()
        self.broker.yolo.stop()
        self.broker._init_yolo(timers=False)
        self.addCleanup(self.broker.yolo.stop)

    def on(self):
        self.broker.yolo_enable(15, "alice", "site")
        self.broker.flush_notifications(10)

    def test_present_approver_holds_nothing_and_the_notices_go_out(self):
        self.here()
        self.on()
        self.assertEqual([len(x.sent) for x in (self.tick, self.tele, self.wp)], [1, 1, 1])   # "YOLO mode is ON"
        self.assertTrue(all(x.sent[0]["title"].startswith("YOLO") for x in (self.tick, self.tele, self.wp)))
        rid = self.ask()
        _, b = self.api("GET", f"/v1/requests/{rid}?wait=5")
        self.assertEqual(json.loads(b)["status"], "approved")
        self.broker.flush_notifications(10)
        self.assertEqual(self.broker._held, {})
        self.assertEqual(self.ev("notify_held"), [])
        self.assertEqual(self.counts(), [1, 1, 1])                  # no prompt was made for it
        self.assertFalse(self.broker.display_ack("alice", "yolo-on", "t1", "shown"))
        self.assertTrue(self.broker.yolo_disable("alice", "site"))
        self.broker.flush_notifications(10)
        self.assertEqual(self.counts(), [2, 2, 2])                  # "YOLO mode is off", not held either

    def test_what_yolo_still_asks_is_held_as_usual(self):
        self.on()
        self.here()
        code, b = self.api("POST", "/v1/requests", {"mode": "store", "names": ["svc"], "op": "update",
                                                    "add_hosts": ["evil.example.com"]})
        self.assertEqual(code, 202, b)
        rid = json.loads(b)["id"]
        self.assertIn(rid, self.broker._held)
        self.assertEqual([e["id"] for e in self.ev("yolo_skipped")], [rid])
