"""Always on a session card: the approval stores an `http_session` / `ws_session` rule bounded by exactly that card.

A throwaway broker per test (the test_sessions / test_ws_sessions harnesses). Every negative case sits beside a positive
control in the same setup.
"""
import _fast  # noqa: F401  (test-only: prompt server shutdown, fake-clock helpers)
import json
import os
import sys
import unittest
from unittest import mock

sys.path.insert(0, os.path.dirname(__file__))
sys.path.insert(0, os.path.join(os.path.dirname(__file__), ".."))
from test_sessions import SBase, KEY  # noqa: E402
from test_ws_sessions import WsBase  # noqa: E402
from secret_broker import autorules  # noqa: E402

STORED = {"id": "r0001", "by": "alice", "at": "2026-11-18T00:00:00Z", "expires_at": None}


class AlwaysMixin:
    def stored(self, cred):
        return list(self.broker.cfg["secrets"][cred].get("auto_rules") or [])

    def always(self, rid, channel="dashboard", **kw):
        code, req = self.broker.decide_via(channel, rid, "approve", "ryan", always=kw.pop("always", True), **kw)
        if req is not None:
            req.done.wait(10)
        return code, req


class HttpAlways(AlwaysMixin, SBase):
    def setUp(self):
        super().setUp()
        self.box = self.new_client("box")
        self.key = self.box["secret"]

    def asked(self, **kw):
        kw.setdefault("methods", ["GET", "HEAD"])
        kw.setdefault("ttl_s", 600)
        kw.setdefault("max_calls", 40)
        r = self.ask(self.key, **kw)
        return r, self.broker._by_id[r["id"]]

    def test_dashboard_always_approves_and_stores_the_card(self):
        r, req = self.asked()
        self.assertTrue(self.broker.session_always_eligibility(req)[0])
        code, done = self.always(r["id"], session_limits={"ttl_s": 300, "max_calls": None})
        self.assertEqual((code, done.always), (200, "applied"))
        [rule] = self.stored("unifi")
        self.assertEqual(rule["mode"], "http_session")
        self.assertEqual(rule["hosts"], (self.hp(),))
        self.assertEqual(rule["methods"], frozenset({"GET", "HEAD"}))
        self.assertEqual((rule["max_ttl_s"], rule["max_calls"]), (300, 40))
        self.assertEqual(rule["clients"], frozenset({self.box["id"]}))
        self.assertIsNone(rule["expires_at"])
        self.assertEqual(rule["name"], "Always: unifi session")
        res = self.result(r["id"], self.key)
        self.assertEqual(res["status"], "approved")
        self.assertEqual(res["session"]["expires_in"], 300)

    def test_shortened_calls_cap_the_rule(self):
        r, _ = self.asked()
        self.always(r["id"], session_limits={"ttl_s": None, "max_calls": 7})
        [rule] = self.stored("unifi")
        self.assertEqual((rule["max_ttl_s"], rule["max_calls"]), (600, 7))

    def test_next_session_inside_opens_without_prompt_and_a_wider_one_prompts(self):
        r, _ = self.asked()
        self.always(r["id"])
        again = self.ask(self.key, methods=["GET", "HEAD"], ttl_s=600, max_calls=40)
        self.assertEqual(again["status"], "approved")
        self.assertEqual(self.events("auto_rule_used")[-1]["rule_name"], "Always: unifi session")
        wider = self.ask(self.key, methods=["GET", "POST"], ttl_s=600, max_calls=40)
        self.assertEqual(wider["status"], "pending")

    def test_already_covered_is_exists(self):
        r, _ = self.asked()
        self.always(r["id"])
        # A covered request is auto-approved at ask time, so hide the rule while asking.
        rules = self.stored("unifi")
        self.broker.cfg["secrets"]["unifi"].pop("auto_rules")
        r2, req2 = self.asked()
        self.assertEqual(req2.status, "pending")
        self.broker.cfg["secrets"]["unifi"]["auto_rules"] = rules
        code, done = self.always(r2["id"])
        self.assertEqual((code, done.always), (200, "exists"))
        self.assertEqual(len(self.stored("unifi")), 1)

    def test_name_taken_gets_suffix(self):
        self.broker.cfg["secrets"]["unifi"]["auto_rules"] = autorules.parse_stored([{
            **STORED, "name": "Always: unifi session", "mode": "http_session", "hosts": ["localhost"],
            "methods": ["GET"], "max_ttl_s": 60, "max_calls": 1}], "unifi")
        r, _ = self.asked()
        _, done = self.always(r["id"])
        self.assertEqual(done.always, "applied")
        self.assertEqual(sorted(x["name"] for x in self.stored("unifi")),
                         ["Always: unifi session", "Always: unifi session (2)"])

    def test_not_offered_reasons_and_the_request_is_still_approved(self):
        r, req = self.asked()                                   # positive control
        self.assertTrue(self.broker.session_always_eligibility(req)[0])
        cases = {
            "never": lambda: mock.patch.object(type(self.broker), "client_never_auto", lambda s, c: True),
            "backend": lambda: mock.patch.object(type(self.broker.backend), "capabilities", frozenset()),
            "internal": lambda: mock.patch.object(type(self.broker), "_internal_hit", lambda s, n: n[0]),
        }
        for label, patch in cases.items():
            with self.subTest(label):
                r, req = self.asked()
                with patch():
                    ok, why = self.broker.session_always_eligibility(req)
                    self.assertFalse(ok)
                    self.assertTrue(why)
                    code, done = self.always(r["id"])
                self.assertEqual(code, 200)
                self.assertTrue(done.always.startswith("not applied:"), done.always)
                self.assertEqual(self.stored("unifi"), [])
                self.assertEqual(self.result(r["id"], self.key)["status"], "approved")
                for row in self.broker.active_sessions():
                    self.broker.revoke_session(row["pid"], "ryan")

    def test_token_channel_never_creates(self):
        r, req = self.asked()
        req.offered = ("approve", "deny")
        import hashlib
        req.action_hash = hashlib.sha256(b"tok").digest()
        code, done = self.always(r["id"], channel="push", token="tok")
        self.assertEqual(code, 200)
        self.assertFalse(done.always)
        self.assertEqual(self.stored("unifi"), [])

    def test_script_always_is_400(self):
        r, req = self.asked()
        code, done = self.always(r["id"], always="script")
        self.assertEqual((code, done), (400, None))
        self.assertEqual(req.status, "pending")

    def test_audit_names_channel_and_approver(self):
        r, _ = self.asked()
        self.always(r["id"])
        ev = self.events("auto_rule_created")[-1]
        self.assertEqual((ev["channel"], ev["created_by"], ev["rule_mode"]), ("dashboard", "ryan", "http_session"))
        self.assertEqual(ev["rule_client"], self.box["id"])
        self.assertNotIn("purpose", json.dumps(ev).lower())

    # -- the approval page (Task 2) ----------------------------------------------------------------
    def test_card_offers_always_grants(self):
        self.asked()
        _, page, _ = self.get("/")
        self.assertIn("name=decision value=approve_grant_risk_client_always", page)
        self.assertIn("name=decision value=approve_grant_any_client_always", page)
        self.assertNotIn("name=decision value=approve_always", page)         # the older session rule: not offered
        self.assertIn("HTTP sessions", page)

    def test_card_says_why_when_not_offered(self):
        self.asked()
        with mock.patch.object(type(self.broker), "client_never_auto", lambda s, c: True):
            _, page, _ = self.get("/")
        self.assertIn("Always not offered: this client is set to never auto-approve", page)
        self.assertNotRegex(page, r"approve_always|_client_always")

    def test_dashboard_post_with_shortened_minutes_stores_them(self):
        r, req = self.asked()
        status, _, hdr = self.post("/decide", {"id": r["id"], "decision": "approve_always", "session_ttl_min": "5"})
        self.assertEqual(status, 303)
        self.assertIn("note=always", str(hdr))
        req.done.wait(10)
        [rule] = self.stored("unifi")
        self.assertEqual((rule["max_ttl_s"], rule["max_calls"]), (300, 40))

    def test_link_page_says_the_rule_was_saved(self):
        r, req = self.asked()
        status, text, _ = self.post(f"/a/{req.nonce}", {"decision": "approve_always"}, csrf=False)
        self.assertEqual(status, 200)
        self.assertIn("Session approved", text)
        self.assertIn("Always: unifi session", text)
        self.assertIn("Policies", text)
        self.assertEqual(len(self.stored("unifi")), 1)

    # -- the Mac app (Task 3) ---------------------------------------------------------------------
    def test_app_always_makes_a_grant(self):
        from secret_broker import approver_api
        r, req = self.asked()
        self.assertNotIn("always", approver_api.offered_actions(self.broker, req))
        self.assertIn("always:risk", approver_api.offered_actions(self.broker, req, 4))
        code, done = self.always(r["id"], channel="app", always=False, always_kind="risk")
        self.assertEqual((code, done.always), (200, "applied"))
        self.assertEqual(self.events("grant_created")[-1]["channel"], "app")
        self.assertEqual(self.stored("unifi"), [])                           # a grant, not a session rule

    def test_app_view_carries_the_always_words(self):
        from secret_broker import approver_api
        _, req = self.asked()
        v = approver_api.request_view(self.broker, req, api=4)
        self.assertNotIn("always_scope", v)
        self.assertIn("HTTP sessions", v["always_labels"]["risk"])
        with mock.patch.object(type(self.broker), "client_never_auto", lambda s, c: True):
            self.assertFalse([a for a in approver_api.offered_actions(self.broker, req, 4) if a.startswith("always:")])

class WsAlways(AlwaysMixin, WsBase):
    def setUp(self):
        super().setUp()
        self.box = self.new_client("box")
        self.key = self.box["secret"]

    def test_ws_always_stores_the_target(self):
        r = self.wask(self.key, ttl_s=600, max_frames=50)
        code, done = self.always(r["id"])
        self.assertEqual((code, done.always), (200, "applied"))
        [rule] = self.stored("ha")
        self.assertEqual(rule["mode"], "ws_session")
        self.assertEqual((rule["host"], rule["scheme"], rule["port"]), ("127.0.0.1", "ws", self.stub.port))
        self.assertEqual((rule["path_prefix"], rule["allow_query"]), ("/api/websocket", False))
        self.assertEqual((rule["max_ttl_s"], rule["max_calls"]), (600, 50))
        self.assertEqual(rule["name"], "Always: ha WebSocket session")

    def test_ws_with_query_allows_query(self):
        r = self.wask(self.key, url=self.wurl("/api/websocket?x=1"))
        self.always(r["id"])
        [rule] = self.stored("ha")
        self.assertEqual((rule["path_prefix"], rule["allow_query"]), ("/api/websocket", True))

    def test_ws_paths_the_matcher_refuses_are_not_offered(self):
        ok_r = self.wask(self.key)                                     # positive control
        self.assertTrue(self.broker.session_always_eligibility(self.broker._by_id[ok_r["id"]])[0])
        for target in ("/api/./websocket", "/api;x/websocket", "/a%41b", "/api/websocket?x=%2541"):
            with self.subTest(target=target):
                req = self.broker._by_id[ok_r["id"]]
                req.spec["target"] = target
                ok, why = self.broker.session_always_eligibility(req)
                self.assertFalse(ok, target)
                self.assertTrue(why)

    def test_ws_path_a_rule_cannot_hold_is_not_offered(self):
        ok_r = self.wask(self.key)                                     # positive control
        self.assertTrue(self.broker.session_always_eligibility(self.broker._by_id[ok_r["id"]])[0])
        req = self.broker._by_id[ok_r["id"]]
        req.spec["target"] = "/a/../b"
        ok, why = self.broker.session_always_eligibility(req)
        self.assertFalse(ok)
        self.assertTrue(why)

    def test_app_offers_always_on_a_ws_session(self):
        from secret_broker import approver_api
        r = self.wask(self.key, url=self.wurl("/?x=1"))
        acts = approver_api.offered_actions(self.broker, self.broker._by_id[r["id"]], 4)
        self.assertIn("always:risk", acts)
        self.assertIn("always:any", acts)

    def test_ws_card_offers_always_grants(self):
        self.wask(self.key, url=self.wurl("/api/websocket?x=1"))
        _, page, _ = self.get("/")
        self.assertIn("name=decision value=approve_grant_risk_client_always", page)
        self.assertNotIn("name=decision value=approve_always", page)

if __name__ == "__main__":
    unittest.main()
