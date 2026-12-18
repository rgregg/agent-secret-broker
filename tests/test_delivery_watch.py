"""How approval prompts reach the approver, and how the broker notices when they don't:
approver app check-ins (approver_app_connected / approver_app_silent, "last seen"), the settled
outcomes the app turns into "Expired: ..." banners, web push send-failure audits, and the push
receipt watchdog (push_unconfirmed, one resend, "has not confirmed pushes since ...")."""
import _fast  # noqa: F401  (test-only: prompt server shutdown, fake-clock helpers)
import json
import os
import sys
import time
import unittest
import urllib.error
import urllib.request

sys.path.insert(0, os.path.dirname(os.path.abspath(__file__)))
import test_e2e as t  # noqa: E402  (module import only: its tests are not re-collected)
import test_approver_http as ah  # noqa: E402
from test_webpush import AUTH, EP, P256DH, Sender, make_store  # noqa: E402

from secret_broker import destguard as _destguard  # noqa: E402
_destguard.allow_loopback_for_tests()
from secret_broker import approver_api, webpush  # noqa: E402
from secret_broker import broker as broker_mod  # noqa: E402

EP2 = "https://fcm.googleapis.com/fcm/send/def456"


class Clock:
    def __init__(self, t=1_000_000.0):
        self.t = t

    def __call__(self):
        return self.t


def store_with(*endpoints, fail=None):
    sender = Sender(fail)
    s = make_store(sender)
    s.watchdog_autostart = False
    s.clock = Clock()
    log = []
    s.log = lambda event, **f: log.append(dict(f, event=event))
    subs = [s.add("alice", ep, P256DH, AUTH, "Mozilla/5.0 (iPhone) Safari/605") for ep in endpoints]
    return s, sender, log, subs


def ev(log, name):
    return [r for r in log if r["event"] == name]


class SendFailures(unittest.TestCase):
    def test_refusals_and_removals_are_audited_per_subscription(self):
        s, sender, log, subs = store_with(EP, EP2, fail={EP: 410, EP2: 500})
        ok, errors = s.send_all({"title": "t", "body": "b", "tag": "x"})
        self.assertEqual(ok, 0)
        self.assertEqual(len(errors), 2)
        removed = ev(log, "webpush_subscription_removed")
        self.assertEqual([(r["subscription"], r["status"]) for r in removed], [(subs[0], 410)])
        failed = ev(log, "webpush_send_failed")
        self.assertEqual([(r["subscription"], r["status"], r["error"]) for r in failed],
                         [(subs[1], 500, "refused")])
        self.assertEqual([d["id"] for d in s.devices()], [subs[1]])
        self.assertNotIn("fcm.googleapis", json.dumps(log))        # no endpoint in the audit

    def test_a_network_failure_is_audited_as_network(self):
        s, sender, log, subs = store_with(EP, fail={EP: None})
        sender.fail = {}

        def boom(sub, data, key, subj, ttl, urgency="high"):
            raise webpush.PushError(None, "connection reset")
        s._send = boom
        s.send_all({"title": "t", "body": "b", "tag": "x"}, receipts={"rid": "r1", "tag": "x"})
        f = ev(log, "webpush_send_failed")[0]
        self.assertEqual((f["status"], f["error"], f["tag"]), (None, "network", "x"))

    def test_an_audit_that_raises_never_breaks_a_send(self):
        s, sender, _, _ = store_with(EP, fail={EP: 500})

        def bad(event, **f):
            raise RuntimeError("disk full")
        s.log = bad
        self.assertEqual(s.send_all({"title": "t", "tag": "x"})[0], 0)


class Watchdog(unittest.TestCase):
    def send(self, s, tag="secret-r1", rid="r1", **kw):
        return s.send_all({"title": "t", "body": "b", "tag": tag}, receipts={"rid": rid, "tag": tag, **kw})

    def nonces(self, sender):
        return [json.loads(c["data"]).get("receipt") for c in sender.calls]

    def arm(self, s, sender):
        """A device whose service worker has answered once (and so is watched from then on)."""
        self.send(s, tag="test", rid=None, resend=False)
        self.assertTrue(s.confirm(self.nonces(sender)[-1]))

    def test_each_device_gets_its_own_receipt(self):
        s, sender, _, _ = store_with(EP, EP2)
        self.send(s)
        n = self.nonces(sender)
        self.assertEqual(len(set(n)), 2)
        for x in n:
            self.assertRegex(x, webpush.RECEIPT_RE)

    def test_a_device_that_never_sent_a_receipt_is_not_watched(self):
        # an older service worker (no receipts) must not be pushed twice for every prompt
        s, sender, log, _ = store_with(EP)
        self.send(s)
        s.clock.t += webpush.CONFIRM_S + 1
        s.check()
        self.assertEqual(len(sender.calls), 1)
        self.assertEqual(ev(log, "push_unconfirmed"), [])
        self.assertIsNone(s.devices()[0]["unconfirmed_since"])

    def test_a_first_receipt_arms_the_device(self):
        s, sender, log, subs = store_with(EP)
        self.send(s)
        self.assertIsNone(s.devices()[0]["last_confirmed"])
        self.assertTrue(s.confirm(self.nonces(sender)[0]))
        self.assertFalse(s.confirm(self.nonces(sender)[0]))         # once
        d = s.devices()[0]
        self.assertEqual(d["last_confirmed"], int(s.clock.t))
        self.assertIsNone(d["unconfirmed_since"])
        self.assertEqual(ev(log, "push_confirmed"), [])             # nothing was unconfirmed

    def test_an_unconfirmed_push_is_audited_resent_once_and_shown(self):
        s, sender, log, subs = store_with(EP, EP2)
        self.arm(s, sender)                                         # arms both? no: only the first answers
        armed = [d["id"] for d in s.devices() if d["last_confirmed"]]
        self.assertEqual(len(armed), 1)
        sender.calls.clear()
        t0 = s.clock.t
        self.send(s)
        s.clock.t += webpush.CONFIRM_S - 1
        s.check()
        self.assertEqual(ev(log, "push_unconfirmed"), [])
        s.clock.t += 2
        s.check()
        un = ev(log, "push_unconfirmed")
        self.assertEqual(len(un), 1)                                # only the watched device
        self.assertEqual((un[0]["subscription"], un[0]["attempt"], un[0]["resent"], un[0]["id"]),
                         (armed[0], 1, True, "r1"))
        self.assertEqual(len(sender.calls), 3)                      # two sends, then one resend
        resent = json.loads(sender.calls[-1]["data"])
        self.assertEqual(resent["tag"], "secret-r1")
        self.assertNotIn(resent["receipt"], self.nonces(sender)[:2])
        dev = {d["id"]: d for d in s.devices()}[armed[0]]
        self.assertEqual(dev["unconfirmed_since"], int(t0))
        s.check()                                                   # checked once only
        self.assertEqual(len(ev(log, "push_unconfirmed")), 1)
        # the resend is not answered either: audited, never sent a third time
        s.clock.t += webpush.CONFIRM_S + 1
        s.check()
        un = ev(log, "push_unconfirmed")
        self.assertEqual([(r["attempt"], r["resent"]) for r in un], [(1, True), (2, False)])
        self.assertEqual(len(sender.calls), 3)
        self.assertEqual({d["id"]: d for d in s.devices()}[armed[0]]["unconfirmed_since"], int(t0))
        # a later push that is answered clears it
        sender.calls.clear()
        self.send(s, tag="secret-r2", rid="r2")
        ep = {x["id"]: x["endpoint"] for x in s._load()["subs"]}[armed[0]]
        mine = [json.loads(c["data"])["receipt"] for c in sender.calls if c["endpoint"] == ep]
        self.assertTrue(s.confirm(mine[0]))
        dev = {d["id"]: d for d in s.devices()}[armed[0]]
        self.assertIsNone(dev["unconfirmed_since"])
        conf = ev(log, "push_confirmed")
        self.assertEqual([(r["subscription"], r["unconfirmed_since"]) for r in conf], [(armed[0], int(t0))])

    def test_a_late_receipt_still_confirms(self):
        s, sender, log, _ = store_with(EP)
        self.arm(s, sender)
        self.send(s)
        late = self.nonces(sender)[-1]
        s.clock.t += webpush.CONFIRM_S + 1
        s.check()
        self.assertIsNotNone(s.devices()[0]["unconfirmed_since"])
        s.clock.t += 60
        self.assertTrue(s.confirm(late))                            # e.g. the phone was offline a minute
        self.assertIsNone(s.devices()[0]["unconfirmed_since"])
        self.assertEqual(len(ev(log, "push_confirmed")), 1)
        # the resend's receipt went with it
        self.assertFalse(s.confirm(self.nonces(sender)[-1]))
        # receipts are not kept forever
        self.send(s, tag="secret-r3", rid="r3")
        old = self.nonces(sender)[-1]
        s.clock.t += webpush.RECEIPT_KEEP_S + 1
        s.check()
        self.assertFalse(s.confirm(old))

    def test_a_settled_request_is_not_resent(self):
        s, sender, log, _ = store_with(EP)
        self.arm(s, sender)
        sender.calls.clear()
        self.send(s)
        s.forget("secret-r1")
        s.clock.t += webpush.CONFIRM_S + 1
        s.check()
        self.assertEqual(len(sender.calls), 1)
        self.assertEqual(ev(log, "push_unconfirmed")[0]["resent"], False)
        self.assertIsNotNone(s.devices()[0]["unconfirmed_since"])   # still counts against the device

    def test_a_test_push_is_never_sent_twice(self):
        s, sender, log, _ = store_with(EP)
        self.arm(s, sender)
        sender.calls.clear()
        self.send(s, tag="test", rid=None, resend=False)
        s.clock.t += webpush.CONFIRM_S + 1
        s.check()
        self.assertEqual(len(sender.calls), 1)
        self.assertNotIn("id", ev(log, "push_unconfirmed")[0])

    def test_a_receipt_with_a_cookie_confirms_but_does_not_arm(self):
        s, sender, log, _ = store_with(EP)
        self.send(s)
        self.assertTrue(s.confirm(self.nonces(sender)[0], arm=False))
        self.assertFalse(s._load()["subs"][0].get("receipts"))
        sender.calls.clear()
        self.send(s, tag="secret-r2", rid="r2")
        s.clock.t += webpush.CONFIRM_S + 1
        s.check()
        self.assertEqual((len(sender.calls), ev(log, "push_unconfirmed")), (1, []))

    def test_a_device_that_stops_answering_is_no_longer_watched(self):
        # e.g. the proxy exemption went away: after a few prompts in a row, no more resends
        s, sender, log, _ = store_with(EP)
        self.arm(s, sender)
        sender.calls.clear()
        for i in range(webpush.DISARM_AFTER + 2):
            self.send(s, tag=f"secret-{i}", rid=f"r{i}")
            s.clock.t += webpush.CONFIRM_S + 1
            s.check()
            s.clock.t += webpush.CONFIRM_S + 1
            s.check()                                               # the resend's miss, if any
        un = [r for r in ev(log, "push_unconfirmed") if r["attempt"] == 1]
        self.assertEqual([r["resent"] for r in un], [True] * (webpush.DISARM_AFTER - 1) + [False])
        stopped = ev(log, "push_watch_stopped")
        self.assertEqual([r["missed_in_row"] for r in stopped], [webpush.DISARM_AFTER])
        self.assertIsNotNone(s.devices()[0]["unconfirmed_since"])    # still shown as not confirming
        # a cookie-less receipt arms it again and resets the count
        n_before = len(sender.calls)
        self.send(s, tag="secret-back", rid="rb")
        self.assertTrue(s.confirm(self.nonces(sender)[n_before]))
        sub = s._load()["subs"][0]
        self.assertEqual((sub["receipts"], sub["missed_in_row"]), (True, 0))

    def test_a_receipt_that_beats_the_send_returning_counts(self):
        s, sender, _, _ = store_with(EP)
        real = sender.__call__

        def fast(sub, data, *a, **k):
            real(sub, data, *a, **k)
            self.assertTrue(s.confirm(json.loads(data)["receipt"]))   # the device answers at once
        s._send = fast
        self.send(s)
        self.assertIsNotNone(s.devices()[0]["last_confirmed"])

    def test_a_failed_send_leaves_no_receipt_behind(self):
        s, sender, _, _ = store_with(EP, fail={EP: 500})
        self.send(s)
        self.assertEqual(len(s._receipts), 0)

    def test_settling_while_the_watchdog_runs_stops_the_resend(self):
        s, sender, log, _ = store_with(EP)
        self.arm(s, sender)
        sender.calls.clear()
        self.send(s)
        mark = s._mark_unconfirmed

        def settle_meanwhile(*a):
            s.forget("secret-r1")                                   # the request is decided right now
            return mark(*a)
        s._mark_unconfirmed = settle_meanwhile
        s.clock.t += webpush.CONFIRM_S + 1
        s.check()
        self.assertEqual(len(sender.calls), 1)
        self.assertEqual(ev(log, "push_unconfirmed")[0]["resent"], False)

    def test_action_tokens_are_not_kept_past_the_check(self):
        s, sender, _, _ = store_with(EP)
        self.arm(s, sender)
        self.send(s)
        self.send(s, tag="secret-r2", rid="r2")
        s.forget("secret-r2")
        self.assertEqual([v["payload"] is None for v in s._receipts.values()], [False, True])
        s.clock.t += webpush.CONFIRM_S + 1
        s.check()
        self.assertTrue(all(v["payload"] is None for v in s._receipts.values() if v["checked"]))

    def test_bad_receipts_are_refused(self):
        s, sender, _, _ = store_with(EP)
        for bad in (None, 7, "", "short", "x" * 65, "bad chars!!!!!!!!!!", "a" * 20):
            self.assertFalse(s.confirm(bad), bad)

    def test_receipts_are_bounded(self):
        s, sender, _, _ = store_with(EP)
        for i in range(webpush.MAX_RECEIPTS + 20):
            self.send(s, tag=f"t{i}", rid=f"r{i}")
        self.assertEqual(len(s._receipts), webpush.MAX_RECEIPTS)
        self.assertFalse(s.confirm(self.nonces(sender)[0]))         # the oldest dropped
        self.assertTrue(s.confirm(self.nonces(sender)[-1]))

    def test_check_never_raises(self):
        s, sender, _, _ = store_with(EP)
        self.arm(s, sender)
        self.send(s)
        s._send = None                                              # the resend blows up
        s.clock.t += webpush.CONFIRM_S + 1
        s.check()


class CheckIns(unittest.TestCase):
    def setUp(self):
        self.clock = Clock()
        self.feed = approver_api.AppFeed(clock=self.clock)
        self.log = []
        self.app = approver_api.Approver({}, None, self.feed, None,
                                         log=lambda event, **f: self.log.append(dict(f, event=event)))
        self.app._start_monitor = lambda: None

    def test_connect_and_silence_are_audited_once_each(self):
        tab = "app-mac"
        self.app.check_in(tab, "mac", "10.0.0.5")
        self.feed.poll_ended(tab)
        for _ in range(5):                                          # long polls back to back: one line
            self.clock.t += 25
            self.app.check_in(tab, "mac", "10.0.0.5")
            self.feed.poll_ended(tab)
        con = ev(self.log, "approver_app_connected")
        self.assertEqual([(r["device"], r["first"], r["peer"]) for r in con], [("mac", True, "10.0.0.5")])
        self.app.sweep()
        self.assertEqual(ev(self.log, "approver_app_silent"), [])
        last = self.clock.t
        self.clock.t += approver_api.SILENT_S + 1
        self.app.sweep()
        self.app.sweep()
        sil = ev(self.log, "approver_app_silent")
        self.assertEqual([(r["device"], r["last_seen"]) for r in sil], [("mac", int(last))])
        self.clock.t += 100
        self.app.check_in(tab, "mac", "10.0.0.5")
        con = ev(self.log, "approver_app_connected")
        self.assertEqual(len(con), 2)
        self.assertEqual((con[1]["first"], con[1]["silent_s"]), (False, int(approver_api.SILENT_S + 101)))

    def test_an_open_poll_is_never_silent(self):
        self.app.check_in("app-mac", "mac", "p")
        self.clock.t += approver_api.SILENT_S * 3
        self.app.sweep()
        self.assertEqual(ev(self.log, "approver_app_silent"), [])
        self.assertEqual(self.feed.devices()[0]["polling"], True)

    def test_a_device_that_comes_back_before_the_sweep_is_still_audited(self):
        self.app.check_in("app-mac", "mac", "p")
        self.feed.poll_ended("app-mac")
        self.clock.t += approver_api.SILENT_S + 5
        self.app.check_in("app-mac", "mac", "p")
        self.assertEqual([r["first"] for r in ev(self.log, "approver_app_connected")], [True, False])

    def test_devices_latest_first(self):
        for name in ("a", "b"):
            self.app.check_in("app-" + name, name, "p")
            self.feed.poll_ended("app-" + name)
            self.clock.t += 120
        rows = self.feed.devices()
        self.assertEqual([r["device"] for r in rows], ["b", "a"])
        self.assertEqual([r["polling"] for r in rows], [False, False])


class Settled(unittest.TestCase):
    def test_only_notified_requests_are_reported_for_a_while(self):
        clock = Clock()
        f = approver_api.AppFeed(clock=clock)
        f.mark_notified("r1", ["deny"])
        f.settled("r1", "expired")
        f.settled("r2", "approved")                                 # never on this app: not reported
        self.assertEqual(f.recent_settled(), [{"id": "r1", "status": "expired"}])
        clock.t += approver_api.SETTLED_KEEP_S + 1
        self.assertEqual(f.recent_settled(), [])

    def test_bounded(self):
        f = approver_api.AppFeed()
        for i in range(approver_api.MAX_SETTLED + 10):
            f.mark_notified(f"r{i}", [])
            f.settled(f"r{i}", "denied")
        got = f.recent_settled()
        self.assertEqual(len(got), approver_api.MAX_SETTLED)
        self.assertEqual(got[-1]["id"], f"r{approver_api.MAX_SETTLED + 9}")


class SettledOverHttp(ah.Base):
    def test_pending_reports_how_a_notified_request_ended(self):
        rid = self.ask()
        self.broker.flush_notifications(10)
        code, _, got = self.app("GET", ah.P + "/pending")
        self.assertEqual((code, got["settled"]), (200, []))
        with self.broker._lock:
            self.broker._by_id[rid].expires = time.time() - 1
            self.broker._expire_locked()
        self.broker.flush_notifications(10)
        end = time.time() + 5
        while time.time() < end:
            _, _, got = self.app("GET", ah.P + "/pending")
            if got["settled"]:
                break
            time.sleep(0.05)
        self.assertEqual(got["requests"], [])
        self.assertEqual(got["settled"], [{"id": rid, "status": "expired"}])

    def test_polls_are_audited_as_check_ins(self):
        self.broker.approver._start_monitor = lambda: None
        for _ in range(3):
            self.assertEqual(self.app("GET", ah.P + "/pending?device=ryans-mac")[0], 200)
        con = self.events("approver_app_connected")
        self.assertEqual([(r["device"], r["first"]) for r in con], [("ryans-mac", True)])
        code, body = self.get("/")
        self.assertIn("Approver app last seen ryans-mac", body)


class Receipts(t.Dashboard):
    def setUp(self):
        super().setUp()
        self.sender = Sender()
        self.store = make_store(self.sender)
        self.store.watchdog_autostart = False
        self.store.log = self.broker.log
        self.broker.push = self.store
        self.store.add("alice", EP, P256DH, AUTH, "Mozilla/5.0 (iPhone) Safari/605")

    def rc(self, body=None, hdr=None, raw=None):
        h = {"Content-Type": "application/json", "X-Requested-With": "asb",
             "Origin": self.broker.cfg["approve_base_url"].rstrip("/")}     # no SSO username: none needed
        h.update(hdr or {})
        h = {k: v for k, v in h.items() if v is not None}
        data = raw if raw is not None else json.dumps(body).encode()
        try:
            r = urllib.request.urlopen(urllib.request.Request(
                self.abase + "/push/receipt", data=data, headers=h, method="POST"), timeout=10)
            return r.status
        except urllib.error.HTTPError as e:
            return e.code

    def nonce(self):
        self.store.send_all({"title": "t", "tag": "x"}, receipts={"rid": "r", "tag": "x"})
        return json.loads(self.sender.calls[-1]["data"])["receipt"]

    def test_a_receipt_confirms_without_a_sign_in(self):
        n = self.nonce()
        self.assertEqual(self.rc({"r": n, "k": "push"}), 204)
        self.assertIsNotNone(self.store.devices()[0]["last_confirmed"])
        self.assertEqual(self.rc({"r": n, "k": "show"}), 204)      # already used: the same answer
        self.assertEqual(self.rc({"r": "A" * 24, "k": "push"}), 204)

    def test_guards(self):
        n = self.nonce()
        self.assertEqual(self.rc({"r": n, "k": "push"}, hdr={"X-Requested-With": None}), 403)
        self.assertEqual(self.rc({"r": n, "k": "push"}, hdr={"Content-Type": "text/plain"}), 403)
        self.assertEqual(self.rc({"r": n, "k": "push"}, hdr={"Origin": "https://evil.example"}), 403)
        self.assertEqual(self.rc(raw=b"{" + b" " * 300 + b"}"), 413)
        self.assertEqual(self.rc(raw=b"not json"), 400)
        self.assertEqual(self.rc({"r": n, "k": "other"}), 400)
        self.assertEqual(self.rc({"r": 5, "k": "push"}), 400)
        self.assertEqual(self.rc(["x"]), 400)
        self.assertIsNone(self.store.devices()[0]["last_confirmed"])   # none of those counted

    def test_junk_cannot_crowd_out_a_real_receipt_and_a_flood_is_audited(self):
        n = self.nonce()
        self.broker.RECEIPT_LIMIT_PER_MIN = 2
        for c in "BCDE":
            self.assertEqual(self.rc({"r": c * 24, "k": "push"}), 204)
        self.assertEqual(self.rc({"r": n, "k": "push"}), 204)       # still counts after the flood
        self.assertIsNotNone(self.store.devices()[0]["last_confirmed"])
        flood = self.events("push_receipt_flood")
        self.assertEqual([(r["unknown"], r["limit_per_min"]) for r in flood], [(3, 2)])  # once per window

    def sub_flag(self, key):
        return self.store._load()["subs"][0].get(key)

    def test_only_a_receipt_without_a_cookie_arms_the_device(self):
        # with the SSO cookie the proxy may simply have let it through: proves nothing about later receipts
        self.assertEqual(self.rc({"r": self.nonce(), "k": "push"}, hdr={"Cookie": "authentik_proxy=x"}), 204)
        self.assertIsNotNone(self.store.devices()[0]["last_confirmed"])
        self.assertFalse(self.sub_flag("receipts"))
        self.assertEqual(self.rc({"r": self.nonce(), "k": "push"}), 204)
        self.assertTrue(self.sub_flag("receipts"))

    def test_a_body_is_required_and_capped(self):
        import http.client
        port = int(self.abase.rsplit(":", 1)[1])
        origin = self.broker.cfg["approve_base_url"].rstrip("/")
        for headers, status in (({}, 411), ({"Transfer-Encoding": "chunked"}, 411),
                                ({"Content-Length": "257"}, 413)):
            c = http.client.HTTPConnection("127.0.0.1", port, timeout=10)
            c.putrequest("POST", "/push/receipt", skip_accept_encoding=True)
            for k, v in {"Content-Type": "application/json", "X-Requested-With": "asb", "Origin": origin,
                         **headers}.items():
                c.putheader(k, v)
            c.endheaders()
            self.assertEqual(c.getresponse().status, status, headers)
            c.close()

    def test_a_body_that_never_comes_does_not_hold_a_thread(self):
        import socket
        port = int(self.abase.rsplit(":", 1)[1])
        origin = self.broker.cfg["approve_base_url"].rstrip("/")
        old = broker_mod.RECEIPT_READ_S
        broker_mod.RECEIPT_READ_S = 0.5
        self.addCleanup(setattr, broker_mod, "RECEIPT_READ_S", old)
        sock = socket.create_connection(("127.0.0.1", port), timeout=10)
        self.addCleanup(sock.close)
        sock.sendall((f"POST /push/receipt HTTP/1.1\r\nHost: x\r\nContent-Type: application/json\r\n"
                      f"X-Requested-With: asb\r\nOrigin: {origin}\r\nContent-Length: 200\r\n\r\n{{").encode())
        t0 = time.time()
        got = sock.recv(100)                    # the broker gives up and closes: EOF
        self.assertEqual(got, b"")
        self.assertLess(time.time() - t0, 5)

    def test_get_on_the_receipt_path_never_reaches_the_identity_check(self):
        import http.client
        port = int(self.abase.rsplit(":", 1)[1])
        c = http.client.HTTPConnection("127.0.0.1", port, timeout=10)
        c.request("GET", "/push/receipt", headers={"X-authentik-username": "alice"})
        self.assertEqual(c.getresponse().status, 405)
        c.close()

    def test_non_canonical_paths_are_refused_before_any_identity(self):
        import http.client
        port = int(self.abase.rsplit(":", 1)[1])
        spoofed = {"X-authentik-username": "alice"}         # what a proxy exemption might let through
        for method in ("GET", "POST"):
            for path in ("/push//receipt", "/x/../push/receipt", "/push%2Freceipt", "/./push/receipt",
                         "/request/abc/../../settings", "/push/receipt/..", "http://evil/push/receipt"):
                c = http.client.HTTPConnection("127.0.0.1", port, timeout=10)
                c.request(method, path, body=b"{}" if method == "POST" else None, headers=spoofed)
                r = c.getresponse()
                self.assertEqual(r.status, 400, (method, path))
                r.read()
                c.close()
        self.assertEqual(self.events("approval_forbidden"), [])
        code, _ = self.get("/")                                 # canonical paths still work
        self.assertEqual(code, 200)
        code, _ = self.get("/settings?x=%2F..%2F")              # a query may hold anything
        self.assertEqual(code, 200)

    def test_unconfirmed_device_shows_on_the_dashboard_and_settings(self):
        sid = self.store.devices()[0]["id"]
        with self.store._lock:
            data = self.store._load()
            data["subs"][0]["unconfirmed_since"] = 1_700_000_000
            self.store._save(data)
        line = ("has not confirmed pushes since <time datetime='2023-11-14T22:13:20Z' data-lt=dt "
                "title='2023-11-14 22:13:20 UTC'>2023-11-14 22:13 UTC</time>")
        _, body = self.get("/")
        self.assertIn(line, body)
        _, body = self.get("/settings")
        self.assertIn("Approval prompt delivery", body)
        self.assertIn(line, body)
        self.assertIn(sid, body)

    def test_test_push_carries_a_receipt_and_is_never_resent(self):
        import urllib.parse
        form = urllib.parse.urlencode({"csrf": self.broker.csrf_token("alice")}).encode()

        class NoFollow(urllib.request.HTTPRedirectHandler):
            def redirect_request(self, *a, **k):
                return None
        try:
            urllib.request.build_opener(NoFollow).open(urllib.request.Request(
                self.abase + "/push/test", data=form, headers={"X-authentik-username": "alice"},
                method="POST"), timeout=10)
        except urllib.error.HTTPError as e:
            self.assertEqual(e.code, 303)
        self.assertIn("receipt", json.loads(self.sender.calls[-1]["data"]))
        r = list(self.store._receipts.values())[-1]
        self.assertEqual((r["tag"], r["open"]), ("test", False))


class YoloNotices(t.Dashboard):
    """YOLO mode's on/off notices have no buttons and are not approval prompts: web push sends them without a
    receipt code, so the watchdog never follows them up or resends them."""

    def setUp(self):
        super().setUp()
        self.addCleanup(self.broker.yolo.stop)
        self.sender = Sender()
        self.store = make_store(self.sender)
        self.store.watchdog_autostart = False
        self.store.clock = Clock(time.time())
        self.broker.push = self.store
        self.store.add("alice", EP, P256DH, AUTH, "Mozilla/5.0 (iPhone) Safari/605")
        with self.store._lock:                       # an armed device: a prompt to it would be watched
            data = self.store._load()
            data["subs"][0]["receipts"] = True
            self.store._save(data)
        self.broker.notifier = webpush.WebPushNotifier(self.store, webpush.parse_actions({}))

    def pushes(self, n):
        end = time.time() + 5
        while len(self.sender.calls) < n and time.time() < end:
            time.sleep(0.05)
        return [json.loads(c["data"]) for c in self.sender.calls]

    def test_yolo_notices_carry_no_receipt_and_are_never_resent(self):
        self.broker.yolo_enable(5, "alice", "dashboard")
        self.broker.yolo_disable("alice", "dashboard")
        got = self.pushes(2)
        # sent on the notify worker pool: in either order
        self.assertEqual(sorted(d["title"] for d in got), ["YOLO mode is ON", "YOLO mode is off"])
        for d in got:
            self.assertNotIn("receipt", d)
            self.assertNotIn("actions", d)
            self.assertNotIn("token", d)
        self.assertEqual(len(self.store._receipts), 0)
        self.store.clock.t += webpush.CONFIRM_S + 1
        self.store.check()
        self.assertEqual(len(self.sender.calls), 2)
        self.assertEqual(self.events("push_unconfirmed"), [])
        self.assertIsNone(self.store.devices()[0]["unconfirmed_since"])

    def test_a_prompt_still_carries_one(self):
        self.ask()
        self.assertIn("receipt", self.pushes(1)[0])


class CanonicalPath(unittest.TestCase):
    def test_canonical_paths(self):
        ok = ("/", "/settings", "/request/AbC-_9", "/credentials/my-key", "/push/receipt", "/x/",
              "/settings?q=/../%2F", "/sw.js")
        bad = ("", "x", "//", "/a//b", "/a/./b", "/a/../b", "/..", "/a/..", "/a%2Fb", "/a b", "/a\\b",
               "http://h/x", "/caf\u00e9")
        for p in ok:
            self.assertTrue(broker_mod._canonical_path(p), p)
        for p in bad:
            self.assertFalse(broker_mod._canonical_path(p), p)


class Worker(unittest.TestCase):
    def test_receipts_are_sent_without_cookies(self):
        js = broker_mod._SERVICE_WORKER
        fn = js[js.index("function receipt("):]
        fn = fn[:fn.index("\n}\n")]
        self.assertIn("credentials:'omit'", fn)
        self.assertIn("redirect:'manual'", fn)
        self.assertNotIn("same-origin", fn)


class Lines(unittest.TestCase):
    def test_ago(self):
        now = 1_700_000_000
        self.assertEqual(broker_mod._ago(now - 5, now), "just now")
        self.assertEqual(broker_mod._ago(now - 300, now), "5 min ago")
        self.assertEqual(broker_mod._ago(now - 7200, now), "2 h ago")
        self.assertEqual(broker_mod._ago(now - 200000, now), "on 2023-11-12 at 14:40 UTC")


if __name__ == "__main__":
    unittest.main()
