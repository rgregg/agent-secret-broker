"""Approver API level 5: the choices only the approval page used to offer, made in the app (secret_broker/appchoices.py).

Remembering or replacing a host key, shortening a session's limits, approving a plan for less time, picking
proposal entries and shortening their expiry. The broker checks each one exactly as for the page's form: an app can
choose nothing the page could not."""
import _fast  # noqa: F401  (test-only: prompt server shutdown, fake-clock helpers)
import os
import sys
import unittest
from unittest import mock

sys.path.insert(0, os.path.dirname(os.path.abspath(__file__)))
import test_exec_unpinned as tu  # noqa: E402
import test_rules_proposals as trp  # noqa: E402
import test_sessions as ts  # noqa: E402
from plan_base import PBase  # noqa: E402
from test_approver_review import AppMixin, bare  # noqa: E402
from secret_broker import appchoices, approver_api  # noqa: E402

BAD = (400, {"ok": False})
OK = (200, {"ok": True})


class Shapes(unittest.TestCase):
    def test_parse(self):
        self.assertEqual(appchoices.parse(None), {})
        for good in ({"exec_host": "remember"}, {"exec_host": "replace", "confirm_replace": True},
                     {"session_limits": {"ttl_s": 60}}, {"plan_granted_s": 3600}, {"apply": [0, 2]},
                     {"rules_expiry": "30"}):
            self.assertEqual(appchoices.parse(good), good)
        for bad in ([], "x", {"nope": 1}, {"exec_host": "always"}, {"confirm_replace": True},
                    {"exec_host": "remember", "confirm_replace": True}, {"session_limits": {}},
                    {"session_limits": {"ttl_s": "60"}}, {"session_limits": {"ttl_s": True}},
                    {"session_limits": {"x": 1}}, {"session_limits": {"ttl_s": None}}, {"plan_granted_s": 1.5}, {"apply": []}, {"apply": [1, 1]},
                    {"apply": ["0"]}, {"apply": 0}, {"rules_expiry": 30}, {"session_limits": None},
                    {"apply": None}, {"exec_host": None}, {"rules_expiry": None}, {"plan_granted_s": None},
                    {"confirm_replace": False}, {"exec_host": None, "confirm_replace": False}):
            self.assertIsNone(appchoices.parse(bad), bad)

    def test_labels_are_one_plain_line(self):
        label = appchoices._entry_label({"kind": "guidance", "name": "b\u0435ta\u200b\nx"})    # Cyrillic e
        self.assertNotIn("\u0435", label)
        self.assertIn("U+0435", label)
        self.assertNotIn("\u200b", label)
        self.assertNotIn("\n", label)
        self.assertTrue(label.startswith("Guidance for "))
        self.assertLessEqual(len(appchoices._clean("a" * 500)), appchoices.LABEL_MAX)

    def test_a_choice_for_another_kind_is_refused(self):
        class R:
            mode, spec = "http", {}
        self.assertIsNone(appchoices.decide_kwargs(R, {"apply": [0]}, {}))
        R.mode = "exec"
        self.assertIsNone(appchoices.decide_kwargs(R, {"exec_host": "remember"}, {}))     # a pinned host: no choice
        self.assertEqual(appchoices.decide_kwargs(R, {}, {"a": 1}), {"a": 1})


class Level(AppMixin, bare(trp.Base)):
    def test_only_level_5_rows_carry_choices_and_a_deny_carries_none(self):
        rid = self.one()
        self.assertNotIn("choices", self.view(rid, 4))
        self.assertIn("entries", self.view(rid, 5)["choices"])
        self.assertEqual(self.app(rid, {"decision": "deny", "choices": {"apply": [0]}}), BAD)
        self.assertEqual(approver_api.API_LEVELS[-1], 5)
        self.assertEqual(self.req_(rid).status, "pending")

    def test_a_row_that_cannot_be_approved_carries_no_choices(self):
        rid = self.one()
        with mock.patch.object(approver_api, "offered_actions", return_value=["deny"]):     # held, say
            self.assertEqual(self.view(rid, 5)["choices"], {})


class ExecHost(AppMixin, bare(tu.Run)):
    def approve(self, rid, confirmed=False, **choices):
        v = self.view(rid)
        return self.app(rid, {"decision": "approve", "reviewed": v["review"]["digest"], "confirmed": confirmed,
                              "choices": choices})

    def test_remember_a_new_host(self):
        rid = self.pending(**self.new())
        ch = self.view(rid, 5)["choices"]["exec_host"]
        self.assertEqual([o["value"] for o in ch["options"]], ["once", "remember"])
        self.assertIsNone(ch["not_offered"])
        self.assertNotIn("replace_confirm", ch)
        self.assertEqual(self.approve(rid, exec_host="replace", confirm_replace=True), BAD)     # not a changed key
        self.assertEqual(self.req(rid).status, "pending")
        self.assertEqual(self.approve(rid, exec_host="remember"), OK)
        req = self.req(rid)
        req.done.wait(20)
        self.assertEqual((req.status, req.exec_choice), ("approved", "remember"))
        self.assertEqual(self.lines(tu.NEW), [f"{tu.NEW} {req.spec['presented_key']}"])
        ev = self.events("exec_host_remembered")[-1]
        self.assertEqual((ev["channel"], ev["approver"]), ("app", "app:alice"))

    def test_replace_a_changed_key_needs_its_confirmation(self):
        rid = self.pending(**self.changed())
        ch = self.view(rid, 5)["choices"]["exec_host"]
        self.assertEqual([o["value"] for o in ch["options"]], ["once", "replace"])
        self.assertTrue(ch["replace_confirm"])
        self.assertEqual(self.approve(rid, True, exec_host="remember"), BAD)
        self.assertEqual(self.approve(rid, True, exec_host="replace"), BAD)          # without confirm_replace
        self.assertEqual(self.approve(rid, False, exec_host="replace", confirm_replace=True), BAD)   # nor the review's
        self.assertEqual(self.req(rid).status, "pending")
        self.assertEqual(self.approve(rid, True, exec_host="replace", confirm_replace=True), OK)
        req = self.req(rid)
        req.done.wait(20)
        self.assertEqual(self.lines("nas.example.com"), [f"nas.example.com {req.spec['presented_key']}"])
        self.assertEqual(self.events("exec_host_replaced")[-1]["channel"], "app")
        if getattr(self.broker, "servers", None) is not None:           # the directory's name moved to the new key
            self.assertEqual(self.broker.servers.keys_for("nas.example.com"), [req.spec["presented_fp"]])

    def test_a_key_that_cannot_store_it_offers_once_only(self):
        rid = self.pending(**self.new())
        self.broker.cfg["secrets"]["deploy"]["ssh"] = False         # _exec_remember_why: not an ssh key
        ch = self.view(rid, 5)["choices"]["exec_host"]
        self.assertEqual([o["value"] for o in ch["options"]], ["once"])
        self.assertTrue(ch["not_offered"])
        self.assertEqual(self.approve(rid, exec_host="remember"), BAD)
        self.broker.cfg["secrets"]["deploy"]["ssh"] = True


class Session(AppMixin, bare(ts.SBase)):
    def test_the_app_may_shorten_not_lengthen(self):
        rid = self.ask(ttl_s=600, max_calls=10)["id"]
        ch = self.view(rid, 5)["choices"]["session_limits"]
        self.assertEqual(ch, {"ttl_s": {"min": 30, "max": 600}, "max_calls": {"min": 1, "max": 10}})
        for lim in ({"ttl_s": 601}, {"max_calls": 11}, {"ttl_s": 10}, {"max_calls": 0}):
            self.assertEqual(self.app(rid, {"decision": "approve", "choices": {"session_limits": lim}}), BAD, lim)
        self.assertEqual(self.req_(rid).status, "pending")
        self.assertEqual(self.app(rid, {"decision": "approve", "choices": {"session_limits": {"ttl_s": 300,
                                                                                             "max_calls": 3}}}), OK)
        res = self.result(rid)["session"]
        self.assertEqual((res["expires_in"], res["max_calls"]), (300, 3))


class Plan(AppMixin, bare(PBase)):
    plans_cfg = {"allow_any_body": True}

    def test_a_plan_approved_for_less_time(self):
        rid = self.submit()["id"]
        req = self.card(rid)
        durs = self.view(rid, 5)["choices"]["plan_durations"]
        self.assertEqual(durs[0]["seconds"], req.spec["requested_s"])
        self.assertTrue(all(d["seconds"] < req.spec["requested_s"] for d in durs[1:]))
        self.assertTrue(len(durs) > 1)
        v = self.view(rid)
        body = {"decision": "approve", "reviewed": v["review"]["digest"]}
        self.assertEqual(self.app(rid, {**body, "choices": {"plan_granted_s": req.spec["requested_s"] + 60}}), BAD)
        self.assertEqual(self.app(rid, {**body, "choices": {"plan_granted_s": 1234}}), BAD)
        self.assertEqual(req.status, "pending")
        self.assertEqual(self.app(rid, {**body, "choices": {"plan_granted_s": durs[-1]["seconds"]}}), OK)
        req.done.wait(10)
        self.assertEqual((req.status, req.spec["granted_s"]), ("approved", durs[-1]["seconds"]))


class Proposals(AppMixin, bare(trp.Base)):
    def approve(self, rid, **choices):
        v = self.view(rid)
        return self.app(rid, {"decision": "approve", "reviewed": v["review"]["digest"], "confirmed": True,
                              "choices": choices})

    def test_pick_entries_of_a_policy_proposal_and_shorten_the_expiry(self):
        rid = self.one()
        ch = self.view(rid, 5)["choices"]
        self.assertEqual([e["label"] for e in ch["entries"]],
                         ["alpha (http): alpha reads", "Read-only command: qm list", "Guidance for beta"])
        self.assertEqual([e["value"] for e in ch["rules_expiry"]], ["", "30", "90"])
        for bad in ({"apply": [3]}, {"apply": [-1]}, {"rules_expiry": "never"}, {"rules_expiry": "7"},
                    {"exec_host": "remember"}, {"plan_granted_s": 60}):
            self.assertEqual(self.approve(rid, **bad), BAD, bad)
        self.assertEqual(self.req_(rid).status, "pending")
        self.assertEqual(self.approve(rid, apply=[0], rules_expiry="30"), OK)
        req = self.settle(rid)
        self.assertEqual(req.status, "approved")
        (r,) = self.stored()
        self.assertEqual(r["name"], "alpha reads")
        self.assertTrue(r.get("expires_at"))                       # shortened from never to 30 days
        self.assertEqual(self.broker.exec_readonly_entries(), [])  # not picked: not applied
        self.assertNotEqual(self.guid("beta"), trp.GTEXT)

    def test_pick_entries_of_a_guidance_proposal(self):
        code, r = self.propose([{"name": "alpha", "text": "reads are low"}, {"name": "beta", "text": "B2"}])
        self.assertEqual(code, 202, r)
        rid = r["id"]
        self.assertEqual([e["label"] for e in self.view(rid, 5)["choices"]["entries"]],
                         ["Guidance for alpha", "Guidance for beta"])
        self.assertNotIn("rules_expiry", self.view(rid, 5)["choices"])
        self.assertEqual(self.approve(rid, rules_expiry="30"), BAD)
        self.assertEqual(self.approve(rid, apply=[1]), OK)
        self.settle(rid)
        self.assertEqual((self.guid("alpha") == "reads are low", self.guid("beta")), (False, "B2"))


if __name__ == "__main__":
    unittest.main()
