"""The quick prompt (secret_broker/quickprompt.py): every quick place shows the same buttons, decided once.

The main button ("Allow for N min", "Approve" or "Open to enter value"), then Deny, then More options; the
approver apps get it as `quick` (API level 4) and as an APNs category, the token notifications (web push, Home
Assistant, Telegram) as their buttons. A token notification never approves a kind a banner cannot show."""
import _fast  # noqa: F401  (test-only: prompt server shutdown, fake-clock helpers)
import json
import os
import sys
import types
import unittest

sys.path.insert(0, os.path.dirname(os.path.abspath(__file__)))
sys.path.insert(0, os.path.join(os.path.dirname(os.path.abspath(__file__)), ".."))
import test_e2e as t  # noqa: E402
from test_approver_feed import Base  # noqa: E402
from secret_broker import apns, approver_api, notify, quickprompt  # noqa: E402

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
                     {**ok, "command": "echo " + "x" * 200}, {**ok, "command": "env TOKEN=abcdefgh1234 ./run"}):
            self.assertFalse(quickprompt.token_may_approve(R("exec", spec)), spec)
        self.assertTrue(quickprompt.token_may_approve(R("exec", {**ok, "command": "echo" + " ab" * 65})))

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
        self.broker.summarizer = t._Stub("Deletes things", "high")
        high = self.pushed()
        self.assertIn("grant:risk:30", approver_api.offered_actions(self.broker, high, 4))   # still on the card
        self.assertEqual(self.quick(high)["primary"], APPROVE)
        req = self.pushed("/y")
        req.risk = None                         # unrated
        self.assertEqual(self.quick(req)["primary"], APPROVE)
        self.broker.grants_cfg["enabled"] = False
        req = self.pushed("/z")
        self.assertEqual(self.quick(req)["primary"], APPROVE)

    def test_a_root_command_gets_approve_once(self):
        req = self.pushed()
        self.mutate(req, "sudo")
        acts = approver_api.offered_actions(self.broker, req, 4)
        self.assertIn("approve", acts)          # premise: the app may approve it (it shows the review)
        self.assertEqual(self.quick(req), {"primary": APPROVE, "deny": "Deny", "more": "More options"})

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
        self.assertEqual(approver_api.apns_quick(self.broker, req.id), ("ASB_Q_GRANT_30", "grant:risk:30"))
        self.mutate(req, "sudo")
        self.assertEqual(approver_api.apns_quick(self.broker, req.id), ("ASB_Q_APPROVE", "approve"))
        self.mutate(req, "credential")
        self.assertEqual(approver_api.apns_quick(self.broker, req.id), ("ASB_Q_ENTER", "enter"))
        self.assertIsNone(approver_api.apns_quick(self.broker, "gone"))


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

    def test_a_value_typed_on_the_page(self):
        req = self.pushed()
        n = self.renotify(req, "credential")
        self.assertTrue(n.entry)
        self.assertEqual([a.id for a in n.actions], ["deny"])
        self.assertEqual(notify.link_label(n), "Open to enter value")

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
