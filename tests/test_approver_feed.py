"""Approver API, broker side: the `app` notify leaf, the long-poll feed, request views and
the `app` decision channel (secret_broker/approver_api.py). No HTTP routes here."""
import _fast  # noqa: F401  (test-only: prompt server shutdown, fake-clock helpers)
import json
import os
import sys
import threading
import time
import unittest
from unittest import mock

sys.path.insert(0, os.path.dirname(os.path.abspath(__file__)))
import test_e2e as t  # noqa: E402  (module import only)

from secret_broker import destguard as _destguard  # noqa: E402
_destguard.allow_loopback_for_tests()   # test stubs live on 127.0.0.1; no config key does this
from secret_broker import approver_api, notify  # noqa: E402
from secret_broker.broker import CHANNELS  # noqa: E402
from secret_broker.notify import FakeNotifier  # noqa: E402

ISSUER = "https://idp.example/application/o/asb-app/"
BROWSER_ONLY = ("guidance", "rules", "credential", "plan", "sudo")
# every kind whose notification carries no button on a token transport (broker._push)
BUTTONLESS = BROWSER_ONLY + ("ws_message", "exec")


def fake_fetch(url):
    if url.endswith("/.well-known/openid-configuration"):
        return {"jwks_uri": "https://idp.example/jwks"}
    return {"keys": []}


def failing_fetch(url):
    raise OSError("unreachable")


class Base(t.Dashboard):
    approver_cfg = {"issuer": ISSUER, "client_id": "asb-app"}
    grants = None
    fetch = staticmethod(fake_fetch)

    def tweak(self, cfg):
        super().tweak(cfg)
        if self.approver_cfg is not None:
            cfg["approver_api"] = json.loads(json.dumps(self.approver_cfg))
        if self.grants is not None:
            cfg["timed_grants"] = dict(self.grants)

    def setUp(self):
        with mock.patch.object(approver_api, "FETCH_JSON", self.fetch):
            super().setUp()

    def pushed(self, path="/x", headers=None):
        """A pending http request that has been through _push (and its sends)."""
        if headers is None:
            rid = self.ask(path)
        else:
            url = f"http://127.0.0.1:{self.up.server_address[1]}{path}"
            body = {"mode": "http", "names": ["svc"], "method": "GET", "url": url, "headers": headers}
            _, body = self.api("POST", "/v1/requests", body)
            rid = json.loads(body)["id"]
        self.broker.flush_notifications(10)
        return self.broker._by_id[rid]

    def view(self, req):
        return approver_api.request_view(self.broker, req)


for _n in dir(t.Dashboard):         # reuse its helpers, not its tests
    if _n.startswith("test"):
        setattr(Base, _n, None)


class NoConfig(Base):
    approver_cfg = None

    def test_no_config_no_app_leaf(self):
        self.assertIsNone(self.broker.approver)
        self.assertEqual(list(notify.leaves(self.broker.notifier)), [self.notifier])
        self.broker.notifier = notify.MultiNotifier([self.notifier])
        self.assertEqual(list(notify.leaves(self.broker.notifier)), [self.notifier])


class Startup(Base):
    fetch = staticmethod(failing_fetch)

    def test_discovery_failure_logs_one_warning_and_starts(self):
        self.assertIsNotNone(self.broker.approver)
        (ev,) = self.events("approver_api_discovery_failed")
        self.assertIn("warning", ev)
        self.assertEqual(self.pushed().status, "pending")      # the broker works

    def test_bad_config_names_the_field(self):
        cfg = {"approve_base_url": "https://s", "allowed_user": "alice",
               "approver_api": {"issuer": "http://idp.example/", "client_id": "x"}}
        with self.assertRaises(ValueError) as cm:
            t.Broker(cfg, t.MemoryBackend(), FakeNotifier(), None)
        self.assertIn("approver_api.issuer", str(cm.exception))


class Leaf(Base):
    ttl = 300               # long enough for the presence fallback to apply

    def app_leaf(self):
        (leaf,) = [x for x in notify.leaves(self.broker.notifier) if notify.transport_type(x) == "app"]
        return leaf

    def test_app_leaf_added_and_never_held(self):
        self.assertTrue(self.broker.approver.verifier is not None)
        self.assertIs(self.app_leaf().feed, self.broker.approver.feed)
        tick = FakeNotifier(type_name="ticker")
        self.broker.notifier = notify.MultiNotifier([tick])         # a replaced notifier keeps the leaf
        leaf = self.app_leaf()
        self.assertEqual(len(list(notify.leaves(self.broker.notifier))), 2)
        self.broker._presence_autostart = False
        self.broker.presence.beat("alice", True, "t1")
        req = self.pushed()
        held = self.broker._presence_hold_set(req)
        self.assertIn(tick, held)
        self.assertFalse(any(x is leaf for x in held))
        self.assertTrue(self.view(req)["notified"])                 # sent at once, not held
        self.assertEqual(tick.sent, [])                             # the phone transport is held
        self.assertIn(req.id, self.broker._held)

    def test_notified_only_after_push(self):
        gate, orig = threading.Event(), self.broker._push
        self.broker._push = lambda r: (gate.wait(10), orig(r))
        th = threading.Thread(target=self.ask, daemon=True)
        th.start()
        end = time.time() + 5
        while not self.broker._by_id and time.time() < end:
            time.sleep(0.02)
        (req,) = self.broker._by_id.values()
        # Still routing (its push has not run): not in the app's list, like the dashboard hides its card.
        self.assertEqual(self.broker.pending(), [])
        v = self.view(req)
        self.assertEqual((v["notified"], v["banner_actions"]), (False, []))
        gate.set()
        th.join(10)
        self.broker.flush_notifications(10)
        self.assertEqual([r.id for r in self.broker.pending()], [req.id])
        v = self.view(req)
        self.assertEqual((v["notified"], v["banner_actions"]), (True, ["deny", "approve"]))
        # the app never uses the shared action token: its actions do not widen it, and with no
        # action-capable real transport no token is minted at all
        self.assertEqual(req.offered, frozenset())
        self.assertIsNone(req.notification.action_token)
        self.assertIsNone(req.action_hash)

    def test_app_leaf_does_not_widen_push_token(self):
        wp = FakeNotifier(type_name="webpush", supports_actions=("approve", "deny"))
        wp.action_policy = notify.parse_action_policy({"approve_max_risk": "none"}, "x")
        self.broker.notifier = notify.MultiNotifier([wp])
        req = self.pushed()
        (n,) = wp.notifications
        self.assertEqual([a.id for a in n.actions], ["deny"])
        self.assertIsNotNone(n.action_token)
        self.assertEqual(req.offered, frozenset({"deny"}))
        self.assertEqual(self.view(req)["banner_actions"], ["deny", "approve"])    # the app's own entry
        code, _ = self.broker.decide_via("push", req.id, "approve", "push:alice", token=n.action_token)
        self.assertEqual(code, 403)
        self.assertEqual(req.status, "pending")
        self.assertEqual(self.events("decided"), [])
        self.assertEqual(self.broker.decide_via("push", req.id, "deny", "push:alice", token=n.action_token)[0],
                         200)

    def test_real_transport_failure_is_logged_and_request_waits(self):
        class Boom(FakeNotifier):
            def send(self, n):
                raise notify.NotifyError("secret detail must not be logged")
        self.broker.notifier = notify.MultiNotifier([Boom(type_name="ticker")])
        req = self.pushed()
        self.assertEqual(req.status, "pending")
        self.assertTrue(self.view(req)["notified"])
        (ev,) = self.events("notify_failed")
        self.assertEqual((ev["id"], ev["transports"], ev["errors"]), (req.id, ["ticker"], ["NotifyError"]))
        self.assertIn("warning", ev)
        self.assertNotIn("secret detail", json.dumps(ev))
        ok = FakeNotifier(type_name="telegram")
        self.broker.notifier = notify.MultiNotifier([Boom(type_name="ticker"), ok])
        self.pushed("/two")
        self.assertEqual(len(self.events("notify_failed")), 1)          # one real transport delivered

    def test_failure_of_released_held_transport_is_logged(self):
        class Boom(FakeNotifier):
            def send(self, n):
                raise notify.NotifyError("down")
        self.broker.notifier = notify.MultiNotifier([Boom(type_name="ticker")])
        self.broker._presence_autostart = False
        self.broker.presence.beat("alice", True, "t1")
        req = self.pushed()
        self.assertIn(req.id, self.broker._held)
        self.assertEqual(self.events("notify_failed"), [])
        self.broker._release_held(req, "presence_lapsed")
        self.assertEqual(req.status, "pending")
        (ev,) = self.events("notify_failed")
        self.assertEqual((ev["transports"], ev["errors"]), (["ticker"], ["NotifyError"]))

    def test_channel_registry(self):
        ch = CHANNELS["app"]
        self.assertEqual((ch.token_required, ch.may_create_always, ch.may_create_grant, ch.may_create_ssh_rule),
                         (False, True, True, False))


class Override(Base):
    approver_cfg = {"issuer": ISSUER, "client_id": "asb-app", "actions": {"approve_max_risk": "low"}}

    def setUp(self):
        super().setUp()
        self.broker.summarizer = t._Stub("Reads things", "medium")

    def test_banner_actions_follow_override(self):
        v = self.view(self.pushed())
        self.assertEqual(v["risk"]["level"], "medium")
        self.assertEqual(v["banner_actions"], ["deny"])
        self.assertIn("approve", v["actions"])                      # the popover is independent


class Views(Base):
    grants = {"durations": [15, 60]}

    def browser_only(self, req, mode):
        req.mode = mode
        req.spec = {"guidance": {}, "rules": {"entries": [], "note": ""}, "credential": {}, "plan": {"rules": [{}]},
                    "session": {"hosts": ["h.example"], "methods": ["GET"], "ttl_s": 600, "max_calls": 5},
                    "sudo": {"argv": ["ls", "/root"], "user": "root"},
                    "ws_message": {"type": "call_service", "host": "ha.example", "session": "s1", "bytes": 10,
                                   "sha256": "0" * 64, "allowed": []},
                    "exec": {"host": "h.example", "port": 22, "user": "ryan", "command": "ls", "timeout_s": 30,
                             "host_state": "new", "probe": "ready"}}[mode]

    def test_browser_only_modes(self):
        for mode in BUTTONLESS:
            with self.subTest(mode=mode):
                req = self.pushed()
                self.browser_only(req, mode)
                self.broker._push(req)
                self.broker.flush_notifications(10)
                v = self.view(req)
                self.assertEqual(v["actions"], ["deny"])
                # the app's banner keeps its Deny (sent through decide, no token); no token-bearing transport
                # gets a button (security review fix 1)
                self.assertEqual(v["banner_actions"], ["deny"])
                self.assertEqual((req.notification.actions, req.notification.action_token, req.offered),
                                 ([], None, frozenset()))
                for leaf in notify.leaves(self.broker.notifier):
                    if getattr(leaf, "carries_token", True):
                        self.assertEqual(req.notification.for_transport(leaf).actions, [])
                self.assertTrue(v["notified"])
                self.assertTrue(v["browser_url"].startswith("https://secrets.example/a/"))
                self.assertIsNone(v["details"])
                # out of the way of the next request (pending limit); a real banner Deny of each kind is in
                # test_approver_review
                req.status = "denied"

    def test_target_complete(self):
        req = self.pushed()
        self.assertIs(self.view(req)["target_complete"], True)
        req.mode, req.spec = "env", {"argv": ["curl", "https://example.com/"]}
        v = self.view(req)
        self.assertEqual((v["target"], v["target_complete"]), ("run: curl https://example.com/", True))
        # A script the command runs is not in the target: in `details` when request details are on, else nowhere.
        # Either way the card cannot show it, so it is not complete.
        req.spec = {"argv": ["python3", "job.py"]}             # its text was not sent: not visible
        self.assertIs(self.view(req)["target_complete"], False)
        req.spec = {"argv": ["bash", "deploy.sh"],
                    "scripts": [{"path": "deploy.sh", "size": 16, "text": "rm -rf /srv/app\n", "sha256": "0" * 64}]}
        for enabled in (True, False):
            with self.subTest(details=enabled), mock.patch.dict(self.broker.details_cfg, enabled=enabled):
                self.assertIs(self.view(req)["target_complete"], False)
        req.spec = {"argv": ["echo", "x" * 200]}               # the broker keeps 200 characters of a command line
        v = self.view(req)
        self.assertEqual((len(v["target"]), v["target_complete"]), (len("run: ") + 200, False))
        req.spec = {"argv": ["echo", "a\x1bb"]}                # a control character is removed from what is shown
        self.assertIs(self.view(req)["target_complete"], False)
        # The 200-character cut: 200 is whole, 201 is not.
        req.spec = {"argv": ["echo", "x" * 195]}               # "echo " + 195 = 200
        self.assertIs(self.view(req)["target_complete"], True)
        req.spec = {"argv": ["echo", "x" * 196]}
        self.assertIs(self.view(req)["target_complete"], False)
        req.status = "denied"

    def test_target_complete_by_kind(self):
        """Anything an approval covers beyond `target` (and http `details`) makes it incomplete; unknown kinds too."""
        from secret_broker import approver_api as api
        req = self.pushed()
        base = dict(req.spec)

        def partial(mode, spec, **cfg):
            req.mode, req.spec = mode, spec
            with mock.patch.dict(self.broker.details_cfg, **cfg):
                return api._target_partial(self.broker, req)
        # http: headers or a body with request details off are in no field the card sees; storing the response
        # in a credential is the app's.
        self.assertFalse(partial("http", base, enabled=True))
        self.assertFalse(partial("http", dict(base, headers={}), enabled=False))
        self.assertTrue(partial("http", dict(base, headers={"X-A": "1"}), enabled=False))
        self.assertTrue(partial("http", dict(base, body="{}"), enabled=False))
        self.assertTrue(partial("http", dict(base, body_b64="AAE="), enabled=False))
        self.assertFalse(partial("http", dict(base, headers={"X-A": "1"}, body="{}"), enabled=True))
        self.assertTrue(partial("http", dict(base, store_as={"item": "i", "var": "V"}), enabled=True))
        # store: allowed hosts are left out of `target`.
        store = {"op": "create", "item": "i", "field": "f", "value_bytes": 3}
        self.assertFalse(partial("store", store))
        self.assertTrue(partial("store", dict(store, allowed_hosts=["api.example.com"])))
        self.assertFalse(partial("store", dict(store, hosts_after=["a.example"], allowed_hosts=["b"])))
        # session: an HTTP session is all in `target`; a WebSocket one is not (path, port, message policy).
        self.assertFalse(partial("session", {"kind": "http"}))
        self.assertTrue(partial("session", {"kind": "ws"}))
        # ssh_sign: a server name that contradicts a pinned host key.
        with mock.patch.object(type(self.broker), "server_naming", lambda s, r: {"pinned_mismatch": ["SHA256:x"]}):
            self.assertTrue(partial("ssh_sign", {}))
        # ... or with the key saved under that name (a reinstalled server, or a man in the middle).
        with mock.patch.object(type(self.broker), "server_naming",
                               lambda s, r: {"pinned_mismatch": [], "mismatch": ["SHA256:old"]}):
            self.assertTrue(partial("ssh_sign", {}))
        with mock.patch.object(type(self.broker), "server_naming", lambda s, r: {"pinned_mismatch": [], "mismatch": []}):
            self.assertFalse(partial("ssh_sign", {}))
        with mock.patch.object(type(self.broker), "server_naming", lambda s, r: None):
            self.assertFalse(partial("ssh_sign", {}))
        # Reviewed kinds: the text is the review's, never the target's. Unknown kinds fail closed.
        for mode in ("sudo", "exec", "ws_message", "guidance", "rules", "plan", "credential", "later_kind"):
            self.assertTrue(partial(mode, {}), mode)
        req.mode, req.spec = "http", base
        req.status = "denied"

    def test_session_can_be_approved_in_the_app(self):
        for kind in ("http", "ws"):
            with self.subTest(kind=kind):
                req = self.pushed()
                self.browser_only(req, "session")
                if kind == "ws":
                    req.spec.update(kind="ws", scheme="wss")
                self.broker._push(req)
                self.broker.flush_notifications(10)
                v = self.view(req)
                self.assertEqual(v["actions"], ["deny", "approve"])     # level 1: no lasting choice on a session
                self.assertEqual(v["banner_actions"], ["deny", "approve"])
                self.assertTrue(v["notified"])
                acts = approver_api.offered_actions(self.broker, req, 4)
                self.assertIn("grant:any:15", acts)
                self.assertIn("always:any", acts)
                self.assertEqual(v["banner_actions"], ["deny", "approve"])      # a notification never stores one

    def test_offered_actions_grants_and_always(self):
        req = self.pushed()
        acts = approver_api.offered_actions(self.broker, req)
        self.assertEqual(acts, ["deny", "approve", "grant:15", "grant:60"])   # level 1: grant:<m> is up to the rating
        acts = approver_api.offered_actions(self.broker, req, 4)
        for a in ("grant:risk:15", "grant:any:60", "always:risk", "always:any"):
            self.assertIn(a, acts)
        self.assertNotIn("always", acts)                            # the older standing Always: never now
        self.assertNotIn("always_script", acts)
        self.broker.summarizer = t._Stub("Deletes things", "high")
        high = self.pushed("/y")
        self.assertEqual(high.risk["level"], "high")
        self.assertIn("always:risk", approver_api.offered_actions(self.broker, high, 4))   # a human may at any risk
        self.assertIn("grant:15", approver_api.offered_actions(self.broker, high))   # high is as any other
        self.broker.grants_cfg["enabled"] = False
        self.assertFalse([a for a in approver_api.offered_actions(self.broker, req, 4) if a.startswith("grant:")])
        self.assertIn("always:risk", approver_api.offered_actions(self.broker, req, 4))   # Always does not need them

    def test_view_shape(self):
        req = self.pushed()
        v = self.view(req)
        self.assertEqual(set(v), {"id", "mode", "created", "expires", "credentials", "client", "summary",
                                  "summary_source", "risk", "target", "details", "notified", "banner_actions",
                                  "actions", "browser_url", "target_complete"})
        self.assertEqual((v["id"], v["mode"], v["credentials"]), (req.id, "http", ["svc"]))
        self.assertEqual(v["client"], {"name": req.client["name"], "id": req.client["id"]})
        self.assertEqual(v["target"], self.broker._what(req))
        self.assertTrue(v["target"].startswith("GET http://127.0.0.1:"))
        self.assertEqual(v["browser_url"], f"https://secrets.example/a/{req.nonce}")
        json.dumps(v)                                               # serialisable as is
        self.assertNotIn(t.SECRET, json.dumps(v))

    def test_view_caps_summary_and_strips_controls(self):
        req = self.pushed()
        req.summary = "\x1b[31mred\x07\x9b " + "y" * 10240 + "‮"
        req.risk = {"level": "low", "model": "m", "reasons": ["a\x1b]8;;http://evil\x07b"]}
        v = self.view(req)
        self.assertEqual(len(v["summary"]), 500)
        self.assertTrue(v["summary"].startswith("[31mred "))
        self.assertFalse(any(ord(c) < 32 or 0x7f <= ord(c) <= 0x9f for c in v["summary"]))
        self.assertFalse(any(ord(c) < 32 or 0x7f <= ord(c) <= 0x9f for c in v["risk"]["reasons"][0]))

    def test_view_masks_details(self):
        req = self.pushed(headers={"Authorization": "Bearer literal-abc123", "X-Note": "plain"})
        v = self.view(req)
        hdrs = {h[0] if isinstance(h, (list, tuple)) else h["name"]: h for h in v["details"]["headers"]}
        self.assertIn("[masked]", json.dumps(hdrs["Authorization"]))
        self.assertNotIn("literal-abc123", json.dumps(v))


class Feed(unittest.TestCase):
    def test_poll_map_is_bounded_and_evicts_only_idle_devices(self):
        f = approver_api.AppFeed()
        for i in range(approver_api.MAX_POLLERS):
            f.poll_started(f"app-d{i}")
        f.poll_started("app-new")                       # all busy: not tracked, so it holds nothing
        self.assertFalse(f.polling("app-new"))
        self.assertEqual(len(f._polls), approver_api.MAX_POLLERS)
        f.poll_ended("app-d0")
        f.poll_started("app-new")                       # the idle one makes room
        self.assertTrue(f.polling("app-new"))
        self.assertNotIn("app-d0", f._polls)
        self.assertEqual(len(f._polls), approver_api.MAX_POLLERS)

    def test_wait_returns_at_once_when_since_unknown(self):
        f = approver_api.AppFeed()
        f.bump()
        t0 = time.time()
        self.assertEqual(f.wait(f.version + 5, 25, lambda: ()), f.version)
        self.assertLess(time.time() - t0, 0.5)

    def test_wait_wakes_on_fingerprint_change(self):
        f, fp = approver_api.AppFeed(), [("a",)]
        v0 = f.wait(f.version, 0, lambda: tuple(fp))
        out = []
        th = threading.Thread(target=lambda: out.append(f.wait(v0, 10, lambda: tuple(fp))), daemon=True)
        th.start()
        time.sleep(0.2)
        fp.append(("b",))
        th.join(3)
        self.assertEqual(len(out), 1)
        self.assertGreater(out[0], v0)

    def test_change_between_calls_is_not_missed(self):
        f, fp = approver_api.AppFeed(), [("a",)]
        v0 = f.wait(f.version, 0, lambda: tuple(fp))
        fp.append(("b",))                       # changes while no one waits
        t0 = time.time()
        self.assertGreater(f.wait(v0, 10, lambda: tuple(fp)), v0)
        self.assertLess(time.time() - t0, 0.5)

    def test_wait_times_out(self):
        f = approver_api.AppFeed()
        t0 = time.time()
        self.assertEqual(f.wait(f.version, 0.3, lambda: ()), f.version)
        self.assertGreater(time.time() - t0, 0.25)

    def test_waiter_cap(self):
        f = approver_api.AppFeed(max_waiters=8)
        v = f.version
        ths = [threading.Thread(target=f.wait, args=(v, 10, lambda: ()), daemon=True) for _ in range(8)]
        for th in ths:
            th.start()
        end = time.time() + 5
        while f.waiting < 8 and time.time() < end:
            time.sleep(0.02)
        self.assertEqual(f.waiting, 8)
        t0 = time.time()
        self.assertEqual(f.wait(v, 10, lambda: ()), v)               # 9th: answered at once
        self.assertLess(time.time() - t0, 0.5)
        f.bump()
        for th in ths:
            th.join(3)
        self.assertEqual(f.waiting, 0)

    def test_notified_and_forget(self):
        f = approver_api.AppFeed()
        self.assertIsNone(f.notified("r1"))
        v = f.version
        f.mark_notified("r1", ["deny"])
        self.assertEqual((f.notified("r1"), f.version), (["deny"], v + 1))
        f.forget("r1")
        self.assertIsNone(f.notified("r1"))

    def test_notifier_never_raises(self):
        class Bad:
            def mark_notified(self, *a):
                raise RuntimeError("x")

            def bump(self):
                raise RuntimeError("x")

            def forget(self, rid):
                raise RuntimeError("x")
        leaf = approver_api.AppNotifier(Bad())
        n = t.N("T", "x", "u", "tag")
        leaf.send(n)
        leaf.resolved(n, "approved")
        self.assertEqual(notify.transport_type(leaf), "app")
        self.assertEqual(leaf.supports_actions, ("approve", "deny"))


class Wait(Base):
    def test_wait_wakes_on_new_request(self):
        feed = self.broker.approver.feed
        v = feed.wait(feed.version, 0, lambda: approver_api.fingerprint(self.broker))
        out = []
        th = threading.Thread(target=lambda: out.append(
            feed.wait(v, 20, lambda: approver_api.fingerprint(self.broker))), daemon=True)
        th.start()
        time.sleep(0.1)
        t0 = time.time()
        self.ask()
        th.join(2)
        self.assertLess(time.time() - t0, 2.5)
        self.assertEqual(len(out), 1)
        self.assertNotEqual(out[0], v)

    def test_fingerprint(self):
        req = self.pushed()
        self.assertEqual(approver_api.fingerprint(self.broker),
                         ((req.id, True, "low", True, None, None, True), ("yolo", None), ("grants", ())))
        st = self.broker.yolo_enable(5, "alice", "dashboard")    # YOLO mode wakes the app's poll too
        self.addCleanup(self.broker.yolo.stop)
        self.assertEqual(approver_api.fingerprint(self.broker)[-2], ("yolo", st["gen"]))

    def test_finish_bumps(self):
        req = self.pushed()
        feed = self.broker.approver.feed
        v = feed.version
        self.broker.decide_via("dashboard", req.id, "deny", "alice")
        self.assertGreater(feed.version, v)


class Decide(Base):
    grants = {"durations": [15, 60]}

    def decide(self, rid, body, token_id="jti-1"):
        return approver_api.decide(self.broker, rid, body, "alice", "127.0.0.1", token_id)

    def test_decide_app_channel_audit(self):
        req = self.pushed()
        self.assertEqual(self.decide(req.id, {"id": req.id, "decision": "approve", "device": "mac-1"}),
                         (200, {"ok": True}))
        self.assertEqual(self.result(req.id)["status"], "approved")
        (d,) = self.events("decided")
        self.assertEqual((d["channel"], d["approver"], d["device"], d["token_id"], d["approver_peer"]),
                         ("app", "app:alice", "mac-1", "jti-1", "127.0.0.1"))
        self.assertFalse(d["always_requested"])

    def test_deny(self):
        req = self.pushed()
        self.assertEqual(self.decide(req.id, {"decision": "deny"}), (200, {"ok": True}))
        self.assertEqual(self.events("denied")[0]["channel"], "app")

    def test_decide_grant_and_always(self):
        req, req2 = self.pushed(), self.pushed("/other")         # both pending before either is decided
        self.assertEqual(self.decide(req.id, {"decision": "approve", "grant_minutes": 15}), (200, {"ok": True}))
        self.assertEqual(self.decide(req2.id, {"decision": "approve", "always": True, "grant_kind": "any",
                                               "rule_scope": "any"}), (200, {"ok": True}))
        self.result(req.id)
        self.result(req2.id)
        g, a = self.events("decided")
        self.assertEqual((g["grant_minutes"], g["channel"]), (15, "app"))
        self.assertTrue(a["always_requested"])
        made = self.events("grant_created")
        self.assertEqual((made[0]["grant_kind"], made[0]["grant_max_risk"]), ("risk", "low"))   # grant:<m>, API 1-2
        self.assertEqual((made[1]["kind"], made[1]["rule_client"]), ("always", req2.client["id"]))  # never any client
        self.assertEqual(req2.always, "applied")

    def test_always_on_fresh_request(self):
        req = self.pushed()
        self.assertEqual(self.decide(req.id, {"decision": "approve", "always": True}), (400, {"ok": False}))
        self.assertEqual(req.status, "pending")                 # the older standing Always is no longer offered
        self.assertEqual(self.decide(req.id, {"decision": "approve", "always": True, "grant_kind": "any"}),
                         (200, {"ok": True}))
        self.result(req.id)
        self.assertEqual(req.always, "applied")
        self.assertTrue(self.events("decided")[0]["always_requested"])
        self.assertEqual(self.events("decided")[0]["always_kind"], "any")

    def test_always_on_a_high_request_from_the_app(self):
        self.broker.summarizer = t._Stub("Deletes things", "high")
        req = self.pushed()
        self.assertEqual(req.risk["level"], "high")
        self.assertIn("always:risk", approver_api.offered_actions(self.broker, req, 4))
        self.assertEqual(self.decide(req.id, {"decision": "approve", "always": True, "grant_kind": "risk"}),
                         (200, {"ok": True}))
        self.result(req.id)
        self.assertEqual(req.always, "applied")
        (g,) = self.broker.active_grants()
        self.assertEqual((g["kind"], g["max_risk"], g["expires_at"], g["channel"]), ("risk", "high", None, "app"))
        later = self.ask("/z")                                  # a later high request is released by it
        self.assertEqual(self.result(later)["status"], "approved")
        self.assertEqual(self.events("grant_used")[-1]["grant_id"], g["id"])

    def test_decide_refuses_unoffered(self):
        code, text = self.api("POST", "/v1/requests", {"mode": "credential", "names": ["newapi"], "kind": "token",
                                                       "purpose": "for the build", "hosts": ["127.0.0.1"]})
        self.assertEqual(code, 202, text)
        rid = json.loads(text)["id"]
        self.broker.flush_notifications(10)
        req = self.broker._by_id[rid]
        self.assertEqual(req.mode, "credential")
        self.assertEqual(self.decide(rid, {"decision": "approve"})[0], 400)
        self.assertEqual(req.status, "pending")
        self.assertEqual(self.events("decided"), [])
        http = self.pushed()
        for bad in ({"decision": "maybe"}, {"decision": "approve", "grant_minutes": 7},
                    {"decision": "approve", "grant_minutes": "15"}, {"decision": "approve", "always": "x"},
                    {"decision": "approve", "always": "script"},     # not offered for http
                    {"decision": "deny", "always": True}, {"decision": "deny", "grant_minutes": 15},
                    {"decision": "approve", "always": True, "grant_minutes": 15},
                    {"decision": "approve", "rule_scope": "everyone"},
                    {"decision": "approve", "device": "a b"}, {"decision": "approve", "device": "x" * 65},
                    {"decision": "approve", "device": 3}, {"decision": "approve", "extra": 1},
                    {"decision": "approve", "id": "someone-else"}, [1], None):
            with self.subTest(bad=bad):
                self.assertEqual(self.decide(http.id, bad), (400, {"ok": False}))
        self.assertEqual(http.status, "pending")
        self.assertEqual(self.decide(rid, {"decision": "deny"}), (200, {"ok": True}))

    def test_decide_ssh_rule_never_created(self):
        req = self.pushed()
        self.assertEqual(self.decide(req.id, {"decision": "approve", "ssh_rule": {"days": None}})[0], 400)
        self.assertEqual(self.broker.decide_via("app", req.id, "approve", "app:alice", ssh_rule={"days": None})[0],
                         403)
        self.assertEqual(req.status, "pending")
        self.assertEqual(self.events("decided"), [])

    def test_decide_410_after_dashboard_decision(self):
        req = self.pushed()
        self.broker.decide_via("dashboard", req.id, "deny", "alice")
        self.assertEqual(self.decide(req.id, {"decision": "approve"}), (410, {"ok": False}))
        self.assertEqual(self.decide("no-such-id", {"decision": "deny"}), (404, {"ok": False}))
        self.assertEqual(len(self.events("decided")), 1)

    def test_token_id(self):
        self.assertEqual(approver_api.token_id({"jti": "abc"}, "tok"), "abc")
        import hashlib
        self.assertEqual(approver_api.token_id({}, "tok"), hashlib.sha256(b"tok").hexdigest()[:16])
        self.assertEqual(approver_api.token_id({"jti": 5}, "tok"), hashlib.sha256(b"tok").hexdigest()[:16])


class NoBannerDeny(Views):
    """`approver_api.actions.deny: false`: no banner Deny for any kind, the browser-only ones included."""
    approver_cfg = {"issuer": ISSUER, "client_id": "asb-app", "actions": {"deny": False}}

    def test_browser_only_modes(self):
        for mode in BUTTONLESS:
            with self.subTest(mode=mode):
                req = self.pushed()
                self.browser_only(req, mode)
                self.broker._push(req)
                self.broker.flush_notifications(10)
                v = self.view(req)
                self.assertEqual((v["notified"], v["banner_actions"], v["actions"]), (True, [], ["deny"]))
                req.status = "denied"           # out of the way of the next request (pending limit)

    test_session_can_be_approved_in_the_app = None      # covered by Views


if __name__ == "__main__":
    unittest.main()


class ApprovalOptions(Base):
    """API level 3: every approval option, with the card's own words; levels 1-2 keep grant:<m> = option 3."""
    grants = {"durations": [15, 60]}

    def decide(self, rid, body):
        return approver_api.decide(self.broker, rid, body, "alice", "127.0.0.1", "jti-1")

    def test_level_3_offers_each_kind_with_its_words(self):
        req = self.pushed()
        v = approver_api.request_view(self.broker, req, api=4)
        grants = [a for a in v["actions"] if a.startswith(("grant:", "always:"))]
        self.assertEqual(grants, ["grant:risk:15", "grant:risk:60", "grant:any:15", "grant:any:60",
                                  "always:risk", "always:any"])
        self.assertTrue(v["grant_labels"]["risk"].startswith("anything with this credential rated low or lower: "
                                                             "web calls"))
        self.assertTrue(v["grant_labels"]["any"].startswith("everything with this credential, whatever its risk "
                                                            "rating: web calls"))
        self.assertEqual(v["always_labels"], v["grant_labels"])
        self.assertEqual(set(v["grant_confirm"]), {"any"})
        self.assertIn("whatever its risk rating", v["grant_confirm"]["any"])
        self.assertIn("script the broker cannot read", v["grant_confirm"]["any"])    # S2: on a web call too
        self.assertEqual(set(v["always_confirm"]), {"any"})
        self.assertIn("until you revoke it", v["always_confirm"]["any"])
        self.assertNotIn("script the broker cannot read", v["always_confirm"]["any"])   # an Always never covers one
        old = approver_api.request_view(self.broker, req, api=2)
        self.assertNotIn("grant_labels", old)
        self.assertEqual([a for a in old["actions"] if a.startswith("grant:")], ["grant:15", "grant:60"])

    def test_a_high_request_offers_both_kinds(self):
        self.broker.summarizer = t._Stub("Deletes things", "high")
        req = self.pushed()
        v = approver_api.request_view(self.broker, req, api=4)
        self.assertEqual(sorted({a.split(":")[1] for a in v["actions"] if a.startswith("grant:")}), ["any", "risk"])
        self.assertIn("rated high or lower", v["grant_labels"]["risk"])
        # treated as any other request (Ryan, 2026-12-31): an older app's one-tap Allow, and the default
        self.assertTrue([a for a in approver_api.offered_actions(self.broker, req, 2) if a.startswith("grant:")])
        self.assertTrue(v["default_grant"].startswith("grant:risk:"))
        req.risk = {k: v for k, v in __import__("secret_broker.risk", fromlist=["x"]).assess(req.mode, req.names, req.spec).items()
                    if k in ("level", "model", "reasons")}     # what no model verdict gives: "treated as high"
        self.assertEqual(req.risk["level"], "high")              # unrated: everything only, at any level
        self.assertEqual(sorted({a.split(":")[1] for a in approver_api.offered_actions(self.broker, req, 4)
                                 if ":" in a}), ["any"])
        self.assertFalse([a for a in approver_api.offered_actions(self.broker, req, 2) if a.startswith("grant:")])

    def test_decide_with_a_kind(self):
        for kind, risk in (("risk", "low"), ("any", "medium")):
            self.broker.summarizer = t._Stub("x", risk)
            req = self.pushed(f"/{kind}")
            self.assertEqual(self.decide(req.id, {"decision": "approve", "grant_minutes": 15, "grant_kind": kind}),
                             (200, {"ok": True}))
            self.result(req.id)
            self.assertEqual(self.events("grant_created")[-1]["grant_kind"], kind)
            self.assertEqual(self.events("grant_created")[-1]["channel"], "app")
        req = self.pushed("/exact")
        self.assertEqual(self.decide(req.id, {"decision": "approve", "grant_minutes": 15, "grant_kind": "exact"}),
                         (400, {"ok": False}))                    # an old kind: refused, nothing claimed

    def test_an_app_grant_leads_the_next_offer(self):
        # #136 review S4: remembered under the approver identity, read back by the apps (not under "app:alice")
        req = self.pushed()
        self.assertEqual(self.decide(req.id, {"decision": "approve", "grant_minutes": 60, "grant_kind": "risk"}),
                         (200, {"ok": True}))
        self.result(req.id)
        self.assertEqual(self.events("grant_created")[-1]["channel"], "app")
        user = self.broker.cfg["allowed_user"]
        self.assertEqual(self.broker.grant_prefs.minutes(user, self.broker.grant_durations()), 60)
        self.assertEqual(self.broker.grant_prefs.minutes("app:" + user, ()), 30)     # nothing under the actor
        self.broker.summarizer = t._Stub("x", "medium")          # above the first grant, so it asks
        nxt = self.pushed("/next")
        self.assertEqual(approver_api.request_view(self.broker, nxt, api=4)["default_minutes"], 60)

    def test_a_kind_not_offered_or_malformed_is_400_and_claims_nothing(self):
        self.broker.summarizer = t._Stub("Deletes things", "high")
        req = self.pushed()
        for body in ({"decision": "approve", "grant_minutes": 15, "grant_kind": "root"},      # root: a root command's
                     {"decision": "approve", "always": True, "grant_kind": "ceiling"},     # no Always at level 3
                     {"decision": "approve", "grant_minutes": 15, "grant_kind": "everything"},
                     {"decision": "approve", "grant_kind": "exact"},                        # a kind needs minutes
                     {"decision": "approve", "grant_minutes": 7, "grant_kind": "exact"},
                     {"decision": "deny", "grant_minutes": 15, "grant_kind": "exact"}):
            self.assertEqual(self.decide(req.id, body), (400, {"ok": False}), body)
        self.assertEqual(req.status, "pending")
        self.assertEqual(self.broker.active_grants(), [])

    def test_level_3_gets_the_risk_kind_under_its_old_id(self):
        """An app of before 2026-12-30 (level 3) knows exact, ceiling, any, host and root: it gets `risk` as
        `ceiling` (`root` on a root command) with the new words, `any`, and no Always; its decision makes a risk
        grant."""
        req = self.pushed()
        v = approver_api.request_view(self.broker, req, api=3)
        self.assertEqual([a for a in v["actions"] if ":" in a],
                         ["grant:ceiling:15", "grant:ceiling:60", "grant:any:15", "grant:any:60"])
        self.assertTrue(v["grant_labels"]["ceiling"].startswith("anything with this credential rated low or lower"))
        self.assertEqual(set(v["grant_labels"]), {"ceiling", "any"})
        self.assertNotIn("always_labels", v)
        self.assertEqual(v["default_grant"], f"grant:ceiling:{v['default_minutes']}")
        self.assertEqual(self.decide(req.id, {"decision": "approve", "grant_minutes": 15, "grant_kind": "ceiling"}),
                         (200, {"ok": True}))
        self.result(req.id)
        (g,) = self.broker.active_grants()
        self.assertEqual((g["kind"], g["max_risk"], g["minutes"]), ("risk", "low", 15))
        self.broker.summarizer = t._Stub("x", "medium")          # above the grant, so it asks
        new = approver_api.request_view(self.broker, self.pushed("/n"), api=4)
        self.assertIn("grant:risk:15", new["actions"])                 # level 4: the new ids
        self.assertNotIn("grant:ceiling:15", new["actions"])

    def test_a_session_gets_grants_only_at_level_3(self):
        self.broker.cfg["secrets"]["svc"]["allowed_hosts"] = ["127.0.0.1"]
        _, body = self.api("POST", "/v1/requests", {
            "mode": "session", "names": ["svc"], "purpose": "p", "hosts": ["127.0.0.1"], "methods": ["GET"],
            "source": "t@box"})
        req = self.broker._by_id[json.loads(body)["id"]]
        self.assertFalse([a for a in approver_api.offered_actions(self.broker, req, 2) if a.startswith("grant:")])
        acts = approver_api.offered_actions(self.broker, req, 4)
        self.assertIn("grant:risk:15", acts)
        self.assertIn("grant:any:60", acts)
        self.assertIn("always:risk", acts)
        # a session is rated high by code, and treated as any other request (Ryan, 2026-12-31)
        self.assertEqual(req.risk["level"], "high")
        v = approver_api.request_view(self.broker, req, api=4)
        self.assertEqual(v["quick"]["primary"]["action"], v["default_grant"])
        self.assertTrue(v["default_grant"].startswith("grant:risk:"))

