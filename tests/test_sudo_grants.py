"""Timed approvals for root commands (`asb sudo`): "approve every root command from this machine for N min".

A root grant is stored as its own kind (`root`, mode `sudo`); the card and the apps offer it as the `risk` kind (a root
command is always rated high, so "up to this rating" is every root command). It names no credential, is pinned to the requesting enrolled
client (the machine's sudo client, through its root helper), covers only root commands from it until it expires, and
nothing else covers a root command. The card, the approver apps and the audit record say that scope plainly; every
root command a grant approves is still audited with its exact command line.
"""
import _fast  # noqa: F401  (test-only: prompt server shutdown, fake-clock helpers)
import hashlib
import html
import json
import os
import sys
import unittest

sys.path.insert(0, os.path.dirname(__file__))
sys.path.insert(0, os.path.join(os.path.dirname(__file__), ".."))
from test_sudo_mode import ARGV, SudoBase  # noqa: E402
from secret_broker import approvalopts, approver_api, grants, sudomode  # noqa: E402

ROOT30 = "approve_grant_risk_client_30"
M = "127.0.0.1; client root-helper"        # the machine (its address: no machine-list name yet) and its client


class RootGrant(SudoBase):
    def grant_it(self, decision=ROOT30):
        rid = self.pending()
        status, _, _ = self.decide(rid, decision)
        self.assertIn(status, (200, 302, 303))
        self.assertEqual(self.result(rid)["status"], "approved")
        return rid

    def root_grants(self):
        return [g for g in self.broker.active_grants() if g["kind"] == "root"]

    def test_the_card_offers_it_and_says_the_scope(self):
        rid = self.pending()
        page = html.unescape(self.get("/")[1])
        self.assertIn(ROOT30, page)
        self.assertIn("Every root command", page)
        self.assertIn(f"every root command from {M} (whatever the command), until it expires", page)
        self.assertIn("each one is still recorded in the audit log", page.lower())
        self.assertIn("Approve every root command from this machine for 30 min", page)
        self.assertNotIn("_always", page)                    # never an Always for a root command
        self.assertNotIn("approve_grant_any_", page)         # one kind only: every root command
        self.assertNotIn("approve_grant_root", page)
        self.assertRegex(page, r"name=g_dur id=[^ ]+-d-once value=once checked")   # never the default: Once is
        self.assertNotRegex(page, r"name=g_cov id=[^ ]+ value=risk checked")

    def test_a_grant_approves_later_root_commands_from_that_machine_and_audits_each(self):
        self.grant_it()
        (g,) = self.root_grants()
        self.assertEqual((g["client"], g["secrets"], g["mode"], g["minutes"]), (self.helper.id, [], "sudo", 30))
        made = self.events("grant_created")[-1]
        self.assertEqual(made["grant_kind"], "root")
        self.assertIn(f"every root command from {M} (whatever the command), until it expires",
                      made["grant_covers"])
        self.assertIn("expires 20", made["grant_covers"])
        self.assertIn(f"client id {self.helper.id}", made["grant_covers"])
        n = len(self.notifier.sent)
        argv = ["/usr/bin/apt-get", "install", "-y", "a b"]
        code, b = self.ask(argv=argv)
        self.assertEqual(code, 202, b)
        rid2 = json.loads(b)["id"]
        self.assertEqual(self.result(rid2), {"status": "approved", "approved": True})
        self.assertEqual(len(self.notifier.sent), n)        # nobody was asked
        used = self.events("grant_used")[-1]
        self.assertEqual((used["grant_kind"], used["grant_id"]), ("root", g["id"]))
        self.assertEqual(used["command"], "/usr/bin/apt-get install -y 'a b'")
        self.assertEqual(used["argv"], argv)
        self.assertEqual(self.events("approved")[-1]["via"], "policy")
        # the remembered duration is shared with every other timed approval
        self.assertEqual(self.broker.grant_prefs.minutes("alice", self.broker.grant_durations()), 30)

    def test_another_machine_is_never_covered(self):
        second = self.mk("second-box")
        self.enable(clients=[self.helper.id, second.id])
        self.grant_it()
        code, b = self.ask(c=second)
        self.assertEqual(code, 202, b)
        rid = json.loads(b)["id"]
        self.assertEqual(self.broker._by_id[rid].status, "pending")
        self.assertEqual([e for e in self.events("grant_used") if e["request_id"] == rid], [])

    def test_an_expired_grant_covers_nothing(self):
        self.grant_it()
        self.offset += 30 * 60 + 1
        rid = self.pending()
        self.assertEqual(self.result_now(rid)["status"], "pending")
        self.assertEqual(self.root_grants(), [])
        self.assertTrue(self.events("grant_expired"))

    def test_a_revoked_grant_covers_nothing(self):
        self.grant_it()
        (g,) = self.root_grants()
        self.assertTrue(self.broker.revoke_grant(g["id"], "alice"))
        rid = self.pending()
        self.assertEqual(self.result_now(rid)["status"], "pending")

    def assert_ended_for_good(self, reason):
        """The root grant is gone (not suspended) with an audited reason; putting the setting back never revives it."""
        self.assertEqual(self.root_grants(), [])
        (ev,) = [e for e in self.events("grant_revoked") if e.get("grant_kind") == "root"]
        self.assertEqual((ev["revoked_by"], ev["rule_client"]), ("broker", self.helper.id))
        self.assertIn(reason, ev["reason"])
        self.broker.sudo_cfg = sudomode.parse_config({"enabled": True, "clients": [self.helper.id]})
        self.broker.grants_cfg = grants.parse_config(None)
        rid = self.pending()
        self.assertEqual(self.result_now(rid)["status"], "pending")
        self.assertEqual(self.root_grants(), [])

    def test_taking_the_client_off_sudo_clients_ends_it_for_good(self):
        self.grant_it()
        self.enable(clients=[])
        code, _ = self.ask()
        self.assertEqual(code, 403)                         # refused before any grant is looked at
        self.broker._end_root_grants()                      # the sweeper (every 15 s) ends it at once
        self.assert_ended_for_good("sudo.clients")

    def test_off_then_on_again_does_not_bring_it_back(self):
        self.grant_it()
        self.enable(clients=[])
        self.enable()                                       # back before anything looked: the next request ends it
        rid = self.pending()
        self.assertEqual(self.result_now(rid)["status"], "pending")
        self.assertEqual(self.root_grants(), [])

    def test_turning_root_grants_off_ends_them_for_good(self):
        self.grant_it()
        self.enable(timed_grants=False)
        rid = self.pending()
        self.assertEqual(self.result_now(rid)["status"], "pending")
        self.assert_ended_for_good("sudo.timed_grants")

    def test_turning_timed_grants_off_ends_them_for_good(self):
        self.grant_it()
        self.broker.grants_cfg = {**self.broker.grants_cfg, "enabled": False}
        self.broker._end_root_grants()
        self.assert_ended_for_good("time-boxed grants are off")

    def test_revoking_the_client_ends_it(self):
        self.grant_it()
        self.broker.grants.revoke_client(self.helper.id)
        self.assertEqual(self.root_grants(), [])

    # B1: the operator's timed-grant cap and kind list govern root grants exactly like the others
    def test_max_risk_below_high_offers_none_and_ends_a_held_one(self):
        self.grant_it()
        for cap in ("none", "low", "medium"):
            self.broker.grants_cfg = grants.parse_config({"max_risk": cap})
            rid = self.pending()
            self.assertEqual(self.result_now(rid)["status"], "pending", cap)
            req = self.broker._by_id[rid]
            self.assertEqual(self.broker.grant_kinds(req)[0], [], cap)
            self.assertNotIn(ROOT30, self.get("/")[1])
            self.decide(rid, ROOT30)
            self.assertEqual(self.result_now(rid)["status"], "pending", cap)
            self.assertNotIn("grant:risk:30", approver_api.request_view(self.broker, req, api=4)["actions"])
        self.assertEqual(self.root_grants(), [])
        (ev,) = [e for e in self.events("grant_revoked") if e.get("grant_kind") == "root"]
        self.assertIn("timed_grants.max_risk is none", ev["reason"])

    def test_a_kind_list_without_root_offers_none_and_ends_a_held_one(self):
        self.grant_it()
        self.broker.grants_cfg = grants.parse_config({"kinds": ["exact", "ceiling", "any"]})
        rid = self.pending()
        self.assertEqual(self.result_now(rid)["status"], "pending")
        self.assertEqual(self.broker.grant_kinds(self.broker._by_id[rid])[0], [])
        self.decide(rid, ROOT30)
        self.assertEqual(self.result_now(rid)["status"], "pending")
        self.assertEqual(self.root_grants(), [])
        (ev,) = [e for e in self.events("grant_revoked") if e.get("grant_kind") == "root"]
        self.assertIn("timed_grants.kinds", ev["reason"])
        self.assertEqual(grants.parse_config({"kinds": ["root"]})["kinds"], ["root"])
        self.assertIn("root", grants.parse_config(None)["kinds"])

    def test_a_suspended_grant_can_be_revoked_while_timed_grants_are_off(self):
        # any kind: a credential grant is only suspended while grants are off, and the Policies page can end it
        g = self.broker.grants.add(["svc"], 5, "any", "*", "alice", "dashboard", "r1", client=self.helper.id)
        self.broker.grants_cfg = {**self.broker.grants_cfg, "enabled": False}
        self.assertTrue(self.broker.revoke_grant(g["id"], "alice"))
        self.assertEqual(self.broker.grants.active(), [])
        self.assertEqual(self.broker.revoke_all_grants("alice"), 0)

    # S2 / S3: the machine is named; the audit line is clipped, the details keep the whole command
    def test_the_machine_list_name_and_the_address_name_the_machine(self):
        self.broker.machines.set("nas", ["127.0.0.1"], [], None, "alice", "dashboard")
        self.pending()
        page = html.unescape(self.get("/")[1])
        self.assertIn("every root command from nas (127.0.0.1); client root-helper (whatever the command)", page)

    def test_a_long_command_is_clipped_in_the_audit_and_whole_in_the_details(self):
        self.grant_it()
        argv = ["/bin/echo"] + [f"w{i:03d}" + "x" * 200 for i in range(40)]
        code, b = self.ask(argv=argv)
        rid = json.loads(b)["id"]
        self.assertEqual(self.result(rid)["status"], "approved")
        used = self.events("grant_used")[-1]
        full = sudomode.display_text(argv)
        self.assertEqual(used["command"], full[:sudomode.AUDIT_COMMAND_CHARS])
        self.assertEqual((used["command_chars"], used["command_clipped"]), (len(full), True))
        self.assertEqual(used["command_sha256"], hashlib.sha256(full.encode()).hexdigest())
        body = html.unescape(self.get(f"/request/{rid}")[1])
        self.assertIn("Full command", body)
        self.assertIn("w039" + "x" * 200, body)

    def test_a_root_grant_covers_no_other_kind_of_request(self):
        self.grant_it()
        self.broker.cfg["secrets"]["svc"]["approval"] = "prompt"
        rid = self.http_as(self.helper)
        self.assertEqual(self.result_now(rid)["status"], "pending")
        # and the matcher itself: a root grant never covers a credential request, in either direction
        (g,) = self.root_grants()
        v = approvalopts.view("http", {"method": "GET"}, [], self.helper.id, "low")
        self.assertEqual(approvalopts.covers(g, v), (False, "mode"))
        self.assertEqual(approvalopts.covers_root(g, "http", self.helper.id), (False, "mode"))
        self.assertEqual(approvalopts.covers_root(g, "sudo", self.other.id), (False, "client"))

    def test_no_credential_grant_covers_a_root_command(self):
        any_grant = {"kind": "any", "mode": "*", "secrets": [], "client": self.helper.id}
        v = approvalopts.view("sudo", {"argv": ARGV}, [], self.helper.id, "low")
        self.assertEqual(approvalopts.covers(any_grant, v), (False, "mode"))
        self.assertEqual(approvalopts.covers_root(any_grant, "sudo", self.helper.id), (False, "mode"))
        rid = self.pending()
        self.assertFalse(self.broker._grant_claim(self.broker._by_id[rid]))

    def test_only_the_root_kind_and_only_for_this_client(self):
        rid = self.pending()
        for decision in ("approve_grant_5", "approve_grant_exact_client_30", "approve_grant_any_client_30",
                         "approve_grant_root_client_30", "approve_grant_risk_any_30", "approve_always",
                         "approve_grant_risk_client_always", "approve_grant_any_client_always",
                         "approve_grant_risk_client_7"):
            self.decide(rid, decision)
            self.assertEqual(self.result_now(rid)["status"], "pending", decision)
        self.assertEqual(self.root_grants(), [])
        for kind in ("ceiling", "root", "any"):
            self.assertEqual(self.broker.decide_via("dashboard", rid, "approve", "alice", grant_minutes=30,
                                                    grant_kind=kind)[0], 400, kind)
        self.assertEqual(self.broker.decide_via("dashboard", rid, "approve", "alice", always_kind="risk")[0], 400)
        self.assertEqual(self.broker._by_id[rid].status, "pending")

    def test_a_root_grant_cannot_be_made_from_another_kind_of_request(self):
        rid = self.http_as(self.helper)
        self.assertEqual(self.broker.decide_via("dashboard", rid, "approve", "alice", grant_minutes=30,
                                                grant_kind="root")[0], 400)
        self.assertEqual(self.root_grants(), [])
        self.assertEqual(self.broker.decide_via("dashboard", rid, "approve", "alice", grant_minutes=30,
                                                grant_kind="risk")[0], 200)     # a credential grant, never root
        self.assertEqual(self.root_grants(), [])

    def test_off_with_sudo_timed_grants_false(self):
        self.enable(timed_grants=False)
        rid = self.pending()
        self.assertNotIn(ROOT30, self.get("/")[1])
        self.decide(rid, ROOT30)
        self.assertEqual(self.result_now(rid)["status"], "pending")
        self.assertEqual(self.root_grants(), [])

    def test_a_grant_made_while_on_stops_when_turned_off(self):
        self.grant_it()
        self.enable(timed_grants=False)
        rid = self.pending()
        self.assertEqual(self.result_now(rid)["status"], "pending")

    def test_the_apps_get_the_same_offer_and_words(self):
        rid = self.pending()
        req = self.broker._by_id[rid]
        v = approver_api.request_view(self.broker, req, api=4)
        self.assertIn("grant:risk:30", v["actions"])
        self.assertEqual(sorted({a.split(":")[1] for a in v["actions"] if a.startswith(("grant:", "always:"))}),
                         ["risk"])
        self.assertFalse([a for a in v["actions"] if a.startswith("always:")])      # never an Always
        self.assertIn(f"every root command from {M}", v["grant_labels"]["risk"])
        self.assertIn(f"Approve every root command from {M}", v["grant_confirm"]["risk"])
        self.assertIsNone(v["default_grant"])               # never the default: Approve once is
        old = approver_api.request_view(self.broker, req, api=2)
        self.assertFalse([a for a in old["actions"] if a.startswith("grant:")])
        self.assertEqual(old["actions"], ["deny", "approve"])
        rv = v["review"]["digest"]
        code, got = approver_api.decide(self.broker, rid, {"decision": "approve", "grant_minutes": 15,
                                                           "grant_kind": "risk", "reviewed": rv,
                                                           "confirmed": True}, "alice",
                                        "127.0.0.1", "jti-1")
        self.assertEqual((code, got), (200, {"ok": True}), got)
        self.assertEqual(self.result(rid)["status"], "approved")
        (g,) = self.root_grants()
        self.assertEqual((g["minutes"], g["channel"], g["client"]), (15, "app", self.helper.id))
        self.assertEqual(self.broker.grant_prefs.minutes("alice", self.broker.grant_durations()), 15)

    def test_a_level_3_app_knows_it_as_root(self):
        rid = self.pending()
        req = self.broker._by_id[rid]
        v = approver_api.request_view(self.broker, req, api=3)
        self.assertEqual([a for a in v["actions"] if a.startswith("grant:")],
                         [f"grant:root:{m}" for m in self.broker.grant_durations()])
        self.assertEqual(set(v["grant_labels"]), {"root"})
        self.assertIn(f"every root command from {M}", v["grant_labels"]["root"])
        self.assertIn(f"Approve every root command from {M}", v["grant_confirm"]["root"])
        code, got = approver_api.decide(self.broker, rid, {"decision": "approve", "grant_minutes": 15,
                                                           "grant_kind": "ceiling", "reviewed": v["review"]["digest"],
                                                           "confirmed": True}, "alice", "127.0.0.1", "jti-1")
        self.assertEqual((code, got), (400, {"ok": False}))                 # `ceiling` is not a root command's id
        code, got = approver_api.decide(self.broker, rid, {"decision": "approve", "grant_minutes": 15,
                                                           "grant_kind": "root", "reviewed": v["review"]["digest"],
                                                           "confirmed": True}, "alice", "127.0.0.1", "jti-2")
        self.assertEqual((code, got), (200, {"ok": True}), got)
        self.assertEqual(self.result(rid)["status"], "approved")
        (g,) = self.root_grants()
        self.assertEqual((g["minutes"], g["channel"]), (15, "app"))

    def test_the_policies_page_lists_it_and_it_survives_a_restart(self):
        self.grant_it()
        rows = [r for r in self.broker.standing_rows() if r.get("grant_kind") == "root"]
        self.assertEqual(len(rows), 1)
        who = f"every root command from client root-helper ({self.helper.id})"
        self.assertIn(who, rows[0]["covers"])
        self.assertIn(who, html.unescape(self.get("/policies")[1]))
        store = grants.GrantStore(self.broker.grants._path, lambda *a, **k: None)
        store.load()
        (g,) = [x for x in store.active() if x["kind"] == "root"]
        self.assertEqual((g["client"], g["target"]), (self.helper.id, grants.ROOT_TARGET))


class Store(unittest.TestCase):
    def test_a_root_grant_is_exactly_its_shape(self):
        s = grants.GrantStore(None, lambda *a, **k: None)
        ok = s.add([], 5, "root", "sudo", "alice", "dashboard", "r1", client="c-1a2b3c4d", target=grants.ROOT_TARGET)
        self.assertEqual(ok["kind"], "root")
        for bad in (dict(names=["svc"]), dict(client="*"), dict(target=None),
                    dict(mode="http"), dict(kind="any")):
            a = dict(names=[], kind="root", mode="sudo", client="c-1a2b3c4d", target=grants.ROOT_TARGET, **{})
            a.update(bad)
            with self.assertRaises(ValueError, msg=bad):
                s.add(a["names"], 5, a["kind"], a["mode"], "alice", "dashboard", "r1", client=a["client"],
                      target=a["target"])

    def test_a_saved_root_grant_that_was_widened_is_dropped(self):
        raw = {"id": "x", "kind": "root", "mode": "sudo", "secrets": [], "client": "c-1a2b3c4d", "minutes": 5,
               "created_at": 1, "expires_at": 2, "created_by": "a", "target": grants.ROOT_TARGET}
        self.assertEqual(grants.GrantStore._parse_new(raw)["kind"], "root")
        for bad in ({"secrets": ["svc"]}, {"client": "*"}, {"mode": "http"}, {"target": ["x", "y"]},
                    {"kind": "any"}):
            with self.assertRaises(ValueError, msg=bad):
                grants.GrantStore._parse_new({**raw, **bad})

    def test_config(self):
        self.assertTrue(sudomode.parse_config(None)["timed_grants"])
        with self.assertRaises(ValueError):
            sudomode.parse_config({"timed_grants": "yes"})


if __name__ == "__main__":
    unittest.main()
