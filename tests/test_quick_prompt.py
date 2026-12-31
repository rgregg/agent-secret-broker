"""The quick prompt (secret_broker/quickprompt.py): every quick place shows the same buttons, decided once.

The main button ("Allow for N min", "Approve" or "Open to enter value"), then Deny, then More options; the
approver apps get it as `quick` (API level 4) and as an APNs category, the token notifications (web push, Home
Assistant, Telegram) as their buttons. A token notification never approves a kind a banner cannot show."""
import _fast  # noqa: F401  (test-only: prompt server shutdown, fake-clock helpers)
import os
import sys
import types
import unittest
from unittest import mock

sys.path.insert(0, os.path.dirname(os.path.abspath(__file__)))
sys.path.insert(0, os.path.join(os.path.dirname(os.path.abspath(__file__)), ".."))
import test_e2e as t  # noqa: E402
from test_approver_feed import Base  # noqa: E402
from secret_broker import apns, approver_api, approver_review, notify, quickprompt  # noqa: E402

GRANT30 = {"action": "grant:risk:30", "label": "Allow for 30 min"}
APPROVE = {"action": "approve", "label": "Approve"}
ENTER = {"action": "enter", "label": "Open to enter value"}
SPECS = {
    "sudo": {"argv": ["/usr/bin/systemctl", "restart", "nginx"], "user": "root"},
    "credential": {"kind": "token", "hosts": ["h.example"]},
    "exec": {"host": "h.example", "port": 22, "user": "ryan", "command": "uptime", "timeout_s": 30, "probe": "ready"},
}


def R(mode, spec):
    return types.SimpleNamespace(mode=mode, spec=spec)


class Unit(unittest.TestCase):
    def test_view(self):
        v = quickprompt.view
        self.assertEqual(v(may_approve=True, deny=True, grant_minutes=30),
                         {"primary": GRANT30, "deny": "Deny", "more": "More options"})
        self.assertEqual(v(may_approve=True, deny=True, grant_minutes=60, place="token")["primary"],
                         {"action": "grant", "label": "Allow for 1 hr"})
        self.assertEqual(v(may_approve=True, deny=True)["primary"], APPROVE)
        self.assertEqual(v(may_approve=False, deny=True, grant_minutes=30),
                         {"primary": None, "deny": "Deny", "more": "More options"})
        self.assertEqual(v(may_approve=True, deny=False, entry=True, grant_minutes=30),
                         {"primary": ENTER, "deny": None, "more": "More options"})

    def test_what_a_token_may_approve(self):
        ok = dict(SPECS["exec"])
        self.assertTrue(quickprompt.token_may_approve(R("exec", ok)))
        self.assertTrue(quickprompt.token_may_approve(R("http", {})))
        self.assertTrue(quickprompt.token_may_approve(R("session", {})))
        for mode in quickprompt.TOKEN_NEVER:
            self.assertFalse(quickprompt.token_may_approve(R(mode, {})), mode)
        for spec in ({**ok, "host_state": "changed"}, {**ok, "host_state": "new"},
                     {**ok, "script": {"text": "uptime\n", "interpreter": "/bin/sh"}},
                     {**ok, "command": "echo" + " ab" * 19}, {**ok, "command": "env TOKEN=abcdefgh1234 ./run"},
                     {**ok, "machine_mismatch": {"x": 1}}):
            self.assertFalse(quickprompt.token_may_approve(R("exec", spec)), spec)
            self.assertFalse(quickprompt.shown_whole(R("exec", spec)), spec)
        self.assertTrue(quickprompt.token_may_approve(R("exec", {**ok, "command": "echo" + " ab" * 18})))  # 58: whole
        for mode in ("sudo", "plan", "guidance", "rules", "ws_message", "credential", "http"):
            self.assertFalse(quickprompt.shown_whole(R(mode, {})), mode)

    def test_apns_categories(self):
        q = apns.quick_category
        self.assertEqual(q("grant:risk:30"), "ASB_Q_GRANT_30")
        self.assertEqual(q("grant:risk:240"), "ASB_Q_APPROVE")      # past the categories iOS has: Approve's
        self.assertEqual(q("approve"), "ASB_Q_APPROVE")
        self.assertEqual(q("enter"), "ASB_Q_ENTER")
        self.assertEqual(q(None), "ASB_Q_NONE")
        self.assertEqual(q("approve", deny=False), "ASB_Q_APPROVE_ND")
        self.assertIn("quick", apns.DEVICE_FEATURES)


class AppQuick(Base):
    """`quick` on GET /pending?api=4: the apps' banner and expanded card."""
    grants = {"durations": [15, 30, 60]}

    def quick(self, req, api=4):
        return approver_api.request_view(self.broker, req, api)["quick"]

    def mutate(self, req, mode, **extra):
        req.mode, req.spec = mode, {**SPECS[mode], **extra}

    def test_a_low_request_gets_allow_for_30_min(self):
        req = self.pushed()
        self.assertEqual(req.risk["level"], "low")
        self.assertEqual(self.quick(req), {"primary": GRANT30, "deny": "Deny", "more": "More options"})
        self.broker.grant_prefs.remember("alice", 60)
        self.assertEqual(self.quick(req)["primary"]["action"], "grant:risk:60")     # the remembered duration
        self.assertNotIn("quick", approver_api.request_view(self.broker, req, 3))   # level 4 only

    def test_approve_once_where_no_timed_one_may_be_the_default(self):
        # a request rated high is treated as any other (Ryan, 2026-12-31): Allow for 30 min
        self.broker.summarizer = t._Stub("Deletes things", "high")
        high = self.pushed()
        self.assertEqual(self.quick(high)["primary"], GRANT30)
        req = self.pushed("/y")
        req.risk = None                         # unrated
        self.assertEqual(self.quick(req)["primary"], APPROVE)
        self.broker.grants_cfg["enabled"] = False
        req = self.pushed("/z")
        self.assertEqual(self.quick(req)["primary"], APPROVE)

    def test_a_root_command_gets_approve_once_answering_its_review(self):
        req = self.pushed()
        self.mutate(req, "sudo")
        acts = approver_api.offered_actions(self.broker, req, 4)
        self.assertIn("approve", acts)          # premise: the app may approve it (it shows the review)
        rv = approver_review.review(self.broker, req)
        q = self.quick(req)
        self.assertEqual(q, {"primary": {**APPROVE, "reviewed": rv.digest, "confirm": rv.confirm}, "deny": "Deny",
                             "more": "More options"})
        self.assertTrue(rv.confirm)
        # the tap is the decision the app sends: the action, the digest and the answer to the review's question
        body = {"decision": "approve", "reviewed": q["primary"]["reviewed"], "confirmed": True}
        self.assertEqual(approver_api.decide(self.broker, req.id, {**body, "confirmed": False}, "alice", "p", "j"),
                         (400, {"ok": False}))
        self.assertEqual(approver_api.decide(self.broker, req.id, {**body, "reviewed": "0" * 64}, "alice", "p", "j"),
                         (409, {"ok": False}))
        self.assertEqual(req.status, "pending")
        self.assertEqual(approver_api.decide(self.broker, req.id, body, "alice", "p", "j"), (200, {"ok": True}))
        self.assertIn(req.status, ("deciding", "approved", "failed"))      # claimed: the review's answer was accepted

    def test_approve_is_never_hidden_because_the_details_do_not_fit(self):
        req = self.pushed()
        for mode, extra in (("sudo", {"argv": ["/usr/bin/echo"] + ["ab"] * 30}),
                            ("exec", {"script": {"text": "uptime\n", "interpreter": "/bin/sh", "sha256": "0" * 64}}),
                            ("exec", {"command": "echo " + "x" * 80})):
            self.mutate(req, mode, **extra)
            rv = approver_review.review(self.broker, req)
            p = self.quick(req)["primary"]
            self.assertEqual((p["action"], p["reviewed"]), ("approve", rv.digest), (mode, extra))
            self.assertFalse(quickprompt.token_may_approve(req))   # a token notification still may not

    def test_a_warning_about_the_machine_gets_no_main_button(self):
        req = self.pushed()
        self.mutate(req, "exec", machine_mismatch={"name": "nas", "address": "10.0.0.9"})
        self.assertIsNone(self.quick(req)["primary"])
        req.mode, req.spec = "ssh_sign", {"host": {"claimed": "nas"}}
        with mock.patch.object(self.broker, "server_naming", lambda r: {"mismatch": True}):
            self.assertTrue(quickprompt.identity_warning(self.broker, req))
        with mock.patch.object(self.broker, "server_naming", lambda r: {"mismatch": False}):
            self.assertFalse(quickprompt.identity_warning(self.broker, req))
            req.spec = {"host": {"claimed": "nas"}}
            with mock.patch.object(self.broker, "server_naming", lambda r: {"pinned_mismatch": True}):
                self.assertTrue(quickprompt.identity_warning(self.broker, req))
            for flag in ("machine_mismatch", "bind_invalid", "chain_mismatch"):
                req.spec = {"host": {"claimed": "nas", flag: True}}
                self.assertTrue(quickprompt.identity_warning(self.broker, req), flag)

    def test_a_held_review_gets_no_main_button(self):
        req = self.pushed()
        self.mutate(req, "exec", probe="checking")
        self.assertIsNone(self.quick(req)["primary"])

    def test_a_value_typed_on_the_page(self):
        req = self.pushed()
        self.mutate(req, "credential")
        self.assertEqual(self.quick(req)["primary"], ENTER)

    def test_a_host_key_to_compare_gets_no_main_button(self):
        req = self.pushed()
        for state in ("changed", "new"):
            self.mutate(req, "exec", host_state=state)
            self.assertEqual(self.quick(req), {"primary": None, "deny": "Deny", "more": "More options"}, state)

    def test_the_banner_policy_applies(self):
        req = self.pushed()
        self.broker.action_policy = notify.parse_action_policy({"approve_max_risk": "none"}, "x")
        self.assertEqual(self.quick(req), {"primary": None, "deny": "Deny", "more": "More options"})
        self.broker.action_policy = notify.parse_action_policy({"deny": False}, "x")
        self.assertEqual(self.quick(req), {"primary": GRANT30, "deny": None, "more": "More options"})
        self.broker.action_policy = None
        for leaf in notify.leaves(self.broker.notifier):        # approver_api.actions overrides the global one
            if isinstance(leaf, approver_api.AppNotifier):
                leaf.action_policy = notify.parse_action_policy({"approve_max_risk": "none"}, "x")
        self.assertIsNone(self.quick(req)["primary"])

    def test_apns_quick_matches_the_app(self):
        req = self.pushed()
        self.assertEqual(approver_api.apns_quick(self.broker, req.id), ("ASB_Q_GRANT_30", {"a": "grant:risk:30"}))
        self.mutate(req, "sudo")
        rv = approver_review.review(self.broker, req)
        self.assertTrue(rv.confirm)       # the push cannot show the question: no main button (the card adds it)
        self.assertEqual(approver_api.apns_quick(self.broker, req.id), ("ASB_Q_NONE", None))
        self.mutate(req, "exec")
        rv = approver_review.review(self.broker, req)
        self.assertIsNone(rv.confirm)     # a pinned host, plain command: the push's Approve answers its review
        self.assertEqual(approver_api.apns_quick(self.broker, req.id)[1], {"a": "approve", "r": rv.digest, "c": False})
        self.mutate(req, "credential")
        self.assertEqual(approver_api.apns_quick(self.broker, req.id), ("ASB_Q_ENTER", {"a": "enter"}))
        self.assertIsNone(approver_api.apns_quick(self.broker, "gone"))

    def test_an_approve_title_never_sends_a_grant(self):
        req = self.pushed()
        with mock.patch.object(apns, "GRANT_MINUTES_MAX", 15):     # 30 min has no category: the title is Approve
            self.assertEqual(approver_api.apns_quick(self.broker, req.id), ("ASB_Q_APPROVE", {"a": "approve"}))

    def test_apns_sends_the_quick_category_only_to_a_device_that_has_it(self):
        import tempfile
        import test_apns as ta
        req = self.pushed()
        store = apns.DeviceStore(os.path.join(tempfile.mkdtemp(), "d.json"))
        apple = ta.FakeApple()
        tr = apns.ApnsNotifier(store, ta.cfg(), sender=apple, autostart=False)
        tr.category_for = lambda rid, ids: approver_api.apns_category(self.broker, rid, ids)
        tr.quick_for = lambda rid: approver_api.apns_quick(self.broker, rid, None)
        tr.is_request = lambda rid: True
        devs = {"ab" * 32: ["grant", "quick"], "cd" * 32: ["grant"], "ef" * 32: []}
        for tok, feats in devs.items():
            store.add("alice", tok, "production", "iPhone", features=feats)
        n = notify.make_notification(rid=req.id, tag="secret-x", title="T", text="x", names=["svc"], risk="low",
                                     url="https://secrets.example/a/N", source="h", summary=None, expires_at=1e12,
                                     transport=tr, grant_minutes=30)
        tr.send(n.for_transport(tr))
        got = {c["token"]: (c["body"]["aps"]["category"], c["body"]["asb"].get("q")) for c in apple.alerts()}
        self.assertEqual(got["ab" * 32], ("ASB_Q_GRANT_30", {"a": "grant:risk:30"}))
        self.assertEqual(got["cd" * 32], ("ASB_GRANT_DENY_30", None))
        self.assertEqual(got["ef" * 32], ("ASB_APPROVE_DENY", None))
        (w,) = [w for (rid, _), w in tr._waiting.items() if w["category"].startswith("ASB_Q_")]
        self.assertEqual(w["q"], {"a": "grant:risk:30"})            # a resend repeats the same main button


class TokenQuick(Base):
    """web push, Home Assistant and Telegram: the buttons on the notification and what its token may decide."""
    grants = {"durations": [15, 30, 60]}

    def setUp(self):
        super().setUp()
        self.fake = notify.FakeNotifier(supports_actions=("deny", "grant", "approve"))
        self.broker.notifier = self.fake

    def renotify(self, req, mode=None, **extra):
        if mode is not None:
            req.mode, req.spec = mode, {**SPECS[mode], **extra}
        self.broker._push(req)
        self.broker.flush_notifications(10)
        return req.notification

    def test_one_main_button_then_deny(self):
        req = self.pushed()
        n = self.renotify(req)
        self.assertEqual([a.id for a in notify.shown(n.actions)], ["grant", "deny"])
        self.assertEqual(n.grant_label, "Allow for 30 min")
        self.assertEqual(req.notify_grant, ("risk", 30))
        # the token that may make the timed approval may approve just once too (less than it may already do)
        self.assertEqual(req.offered, frozenset({"grant", "approve", "deny"}))

    def test_a_short_remote_command_may_be_approved_but_not_a_script_or_a_long_line(self):
        req = self.pushed()
        n = self.renotify(req, "exec")
        self.assertIn("approve", {a.id for a in n.actions} | set(req.offered))
        req.status = "denied"
        for i, extra in enumerate(({"script": {"text": "uptime\n", "interpreter": "/bin/sh", "sha256": "0" * 64}},
                                   {"command": "echo " + "x" * 300})):
            req = self.pushed(f"/y{i}")
            n = self.renotify(req, "exec", **extra)
            self.assertEqual([a.id for a in n.actions], ["deny"], extra)
            self.assertIsNone(req.notify_grant)
            for decision, grant in (("approve", False), ("approve", True)):
                code, _ = self.broker.decide_via("push", req.id, decision, "alice", token=n.action_token,
                                                 notify_grant=grant)
                self.assertEqual(code, 403, extra)
            self.assertEqual(req.status, "pending")
            if i == 0:
                req.status = "denied"
        # the token still denies it (the last one: a denial slows the client's next request)
        self.assertEqual(self.broker.decide_via("push", req.id, "deny", "alice", token=n.action_token)[0], 200)

    def test_a_notification_denies_every_kind_it_may_not_approve(self):
        kinds = (("sudo", {}), ("exec", {"host_state": "changed"}), ("exec", {"host_state": "new"}),  # credential: test_telegram_actions
                 ("exec", {"script": {"text": "x\n", "interpreter": "/bin/sh"}}))
        for i, (mode, extra) in enumerate(kinds):
            req = self.pushed(f"/d{i}")
            n = self.renotify(req, mode, **extra)
            self.assertEqual([a.id for a in n.actions], ["deny"], (mode, extra))
            self.assertEqual(self.broker.decide_via("ha", req.id, "approve", "ha:x", token=n.action_token)[0], 403)
            code, _ = self.broker.decide_via("ha", req.id, "deny", "ha:x", token=n.action_token)
            self.assertEqual((code, req.status), (200, "denied"), (mode, extra))
            self.broker._denied_at.clear()          # the next request is not slowed by this denial

    def test_a_warning_about_the_machine_stops_the_token_approving(self):
        req = self.pushed()
        with mock.patch.object(quickprompt, "identity_warning", lambda b, r: True):
            n = self.renotify(req)
            self.assertEqual([a.id for a in n.actions], ["deny"])          # no main button on the notification
        n = self.renotify(req)
        self.assertIn("grant", [a.id for a in n.actions])                  # control: without the warning it has one
        with mock.patch.object(quickprompt, "identity_warning", lambda b, r: True):   # a warning that appears later
            for grant in (False, True):
                code, _ = self.broker.decide_via("ha", req.id, "approve", "ha:x", token=n.action_token,
                                                 notify_grant=grant)
                self.assertEqual(code, 403)
        self.assertEqual(req.status, "pending")

    def test_a_value_typed_on_the_page(self):
        req = self.pushed()
        n = self.renotify(req, "credential")
        self.assertTrue(n.entry)
        self.assertEqual([a.id for a in n.actions], ["deny"])
        self.assertEqual(notify.link_label(n), "Open to enter value")
        tk = notify.TickerNotifier("http://ha.example", "tok", actions_enabled=True)
        acts = tk.action_list(n.for_transport(self.fake))
        self.assertEqual([a["title"] for a in acts], ["Open to enter value", "Deny"])
        nodeny = notify.make_notification(rid="Rid_1", tag="t", title="T", text="x", names=["n"], risk="high",
                                          url="https://secrets.example/a/N", source="h", summary=None, expires_at=1.0,
                                          transport=tk, approvable=False, entry=True,
                                          default_policy=notify.parse_action_policy({"deny": False}, "x"))
        self.assertEqual([a["title"] for a in tk.action_list(nodeny.for_transport(tk))], ["Open to enter value"])

    def test_telegram_and_ha_render_the_quick_prompt(self):
        tg = notify.TelegramNotifier("123:abc", "42", allowed_users=(7,))
        tk = notify.TickerNotifier("http://ha.example", "tok", actions_enabled=True)
        for leaf in (tg, tk):
            n = notify.make_notification(rid="Rid_1", tag="secret-x", title="T", text="x", names=["svc"],
                                         risk="low", url="https://secrets.example/a/N", source="h", summary=None,
                                         expires_at=1.0, transport=leaf, grant_minutes=30).for_transport(leaf)
            if leaf is tg:
                self.assertEqual([(b["text"], b["callback_data"].split("|")[1]) for b in tg._buttons(n)],
                                 [("Allow for 30 min", "grant"), ("Deny", "deny")])
            else:
                self.assertEqual([(a["title"], a["action"].split("|")[1] if "|" in a["action"] else a["action"])
                                  for a in tk.action_list(n)],
                                 [("Allow for 30 min", "grant"), ("Deny", "deny"), ("More options", "URI")])

    def test_telegram_grant_tap_makes_the_offered_grant(self):
        req = self.pushed()
        n = self.renotify(req)
        code = self.broker.telegram_tap({"rid": req.id, "decision": "grant", "token": n.action_token, "user": 7,
                                         "refused": None})
        self.assertEqual(code, 200)
        g = self.events("grant_created")[0]
        self.assertEqual((g["grant_kind"], g["grant_minutes"], g["channel"]), ("risk", 30, "telegram"))

    def test_a_high_request_gets_allow_and_its_tap_grants_up_to_high(self):
        # Ryan, 2026-12-31: a request rated high is treated as any other, on every quick place
        self.broker.summarizer = t._Stub("Deletes things", "high")
        req = self.pushed()
        self.assertEqual(req.risk["level"], "high")
        n = self.renotify(req)
        self.assertEqual([a.id for a in notify.shown(n.actions)], ["grant", "deny"])
        self.assertEqual(req.notify_grant, ("risk", 30))
        self.assertEqual(approver_api.apns_quick(self.broker, req.id), ("ASB_Q_GRANT_30", {"a": "grant:risk:30"}))
        v = approver_api.request_view(self.broker, req, api=4)
        self.assertNotIn("risk", v["grant_confirm"])                # "up to high" asks no second question
        self.assertNotIn("risk", v.get("always_confirm") or {})
        code = self.broker.telegram_tap({"rid": req.id, "decision": "grant", "token": n.action_token, "user": 7,
                                         "refused": None})
        self.assertEqual(code, 200)
        g = self.events("grant_created")[0]
        self.assertEqual((g["grant_kind"], g["grant_minutes"]), ("risk", 30))
        self.assertEqual([(x["kind"], x["max_risk"]) for x in self.broker.active_grants()], [("risk", "high")])

    def test_a_remote_command_with_a_machine_warning_gets_no_one_tap_grant(self):
        req = self.pushed()
        req.mode, req.spec = "exec", {**SPECS["exec"], "host_fp": "SHA256:" + "A" * 43}
        self.assertTrue(self.broker.quick_grant_ok(req))            # control: a pinned host, no warning
        req.spec["machine_mismatch"] = {"name": "nas", "address": "10.0.0.9"}
        self.assertFalse(self.broker.quick_grant_ok(req))
        self.assertIsNone(approver_api.request_view(self.broker, req, api=4)["default_grant"])
        self.assertFalse([a for a in approver_api.offered_actions(self.broker, req, 2) if a.startswith("grant:")])

    def test_telegram_toasts(self):
        self.assertEqual([notify.tap_text(200, d) for d in ("grant", "approve", "deny")],
                         ["Allowed", "Approved", "Denied"])

    def test_telegram_parses_a_grant_tap(self):
        tg = notify.TelegramNotifier("123:abc", "42", allowed_users=(7,))
        tg._by_rid["Rid_1"] = (5, frozenset({"grant", "deny"}))
        tap = tg._parse({"from": {"id": 7}, "data": "ASB|grant|Rid_1|tok_1",
                         "message": {"message_id": 5, "chat": {"id": 42}}})
        self.assertEqual((tap["refused"], tap["decision"]), (None, "grant"))
        tap = tg._parse({"from": {"id": 7}, "data": "ASB|approve|Rid_1|tok_1",
                         "message": {"message_id": 5, "chat": {"id": 42}}})
        self.assertEqual(tap["refused"], "action")      # only what this message shows


for _n in dir(t.Dashboard):         # reuse its helpers, not its tests
    if _n.startswith("test"):
        for _cls in (AppQuick, TokenQuick):
            if _n not in vars(_cls):
                setattr(_cls, _n, None)


if __name__ == "__main__":
    unittest.main()
