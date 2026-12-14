"""exec naming (approval-options.md, 8.5 and 8.6): a host the key has not pinned whose server presents a key already
pinned under another name reads "192.168.1.5 is the same server as nas.example.com" and offers to remember it as
another name (still asking: a new name is a policy change); "Approve and remember" also names the server in the
directory; and an exec grant is pinned to the host KEY, so it covers every name pinned to that key and nothing after a
rekey."""
import _fast  # noqa: F401  (test-only: prompt server shutdown, fake-clock helpers)
import html
import os
import sys
import unittest

sys.path.insert(0, os.path.dirname(__file__))
sys.path.insert(0, os.path.join(os.path.dirname(__file__), ".."))
import test_exec_intake as ti  # noqa: E402
import test_exec_grants as tg  # noqa: E402
from test_exec_unpinned import FP, Run, Unpinned  # noqa: E402
from secret_broker import sshkey  # noqa: E402

ALIAS = "192.168.1.5"


class Card(Unpinned):
    def test_a_known_key_under_another_name_is_the_same_server_and_still_asks(self):
        self.servers.table[(ALIAS, 22)] = ti.NAS
        rid = self.pending(host=ALIAS)
        sp = self.req(rid).spec
        self.assertEqual((sp["host_state"], sp["same_server"], sp["same_server_pinned"]),
                         ("new", ["nas.example.com"], True))
        card = html.unescape(self.card(rid))
        self.assertIn(f"{ALIAS} is the same server as nas.example.com (same host key; port 22)", card)
        self.assertIn(f"Approve and remember {ALIAS} as another name for nas.example.com", card)
        self.assertIn(FP["nas"], card)
        self.assertNotIn("First time seeing this key", card)
        ev = self.events("exec_host_checked")[-1]
        self.assertEqual((ev["same_server"], ev["same_server_pinned"]), (["nas.example.com"], True))

    def test_an_unknown_key_is_still_first_use(self):
        rid = self.pending(**self.new())
        self.assertNotIn("same_server", self.req(rid).spec)
        card = html.unescape(self.card(rid))
        self.assertIn("First time seeing this key", card)
        self.assertNotIn("same server", card)

    def test_a_directory_name_is_a_label_not_a_pin(self):
        self.pending()                                                  # the initial load is done
        self.broker.servers.save(FP["fresh"], "box.lan", "alice", "dashboard")
        rid = self.pending(**self.new())
        sp = self.req(rid).spec
        self.assertEqual((sp["same_server"], sp["same_server_pinned"]), (["box.lan"], False))
        card = html.unescape(self.card(rid))
        self.assertIn(f"{ti_new()} is the same server as box.lan", card)
        self.assertIn("a label: this key has not pinned it", card)
        self.assertIn(">Approve and remember</button>", card)            # no "another name for": nothing is pinned


def ti_new():
    from test_exec_unpinned import NEW
    return NEW


class Remember(Run):
    def test_remember_pins_the_new_name_and_names_the_server(self):
        self.servers.table[(ALIAS, 22)] = ti.NAS
        rid = self.pending(host=ALIAS)
        self.assertEqual(self.decide_form(rid, "approve_remember")[0], 303)
        self.req(rid).done.wait(20)
        self.assertEqual(self.poll(rid)["exit_code"], 0)
        self.assertEqual(self.lines(ALIAS), [f"{ALIAS} {sshkey.public_line(ti.NAS)}"])
        ent = self.broker.servers.entry(FP["nas"])
        self.assertIn(ALIAS, ent["names"])
        self.assertIn({"address": ALIAS, "from": "observed"}, ent["addresses"])      # where the broker connected
        ev = self.events("server_name_saved")[-1] if self.events("server_name_saved") else \
            self.events("server_name_added")[-1]
        self.assertEqual((ev["host_fp"], ev["server_name"], ev["source"], ev["request_id"]),
                         (FP["nas"], ALIAS, "exec", rid))
        rid = self.pending(host=ALIAS)                                  # pinned now: an ordinary request
        self.assertNotIn("host_state", self.req(rid).spec)

    def test_approve_once_names_nothing(self):
        req = self.go("approve")
        self.assertEqual(self.poll(req.id)["exit_code"], 0)
        self.assertIsNone(self.broker.servers.entry(FP["fresh"]))

    def test_replace_moves_the_name_to_the_new_key(self):
        self.pending()
        self.broker.servers.save(FP["nas"], "nas.example.com", "alice", "dashboard")
        req = self.go("approve_replace", "changed", confirm_replace="1")
        self.assertEqual(self.poll(req.id)["exit_code"], 0)
        self.assertEqual(self.broker.servers.keys_for("nas.example.com"), [FP["fresh"]])
        self.assertEqual(self.broker.servers.entry(FP["nas"])["replaced_by"], FP["fresh"])
        # review N6: the address the broker connected to is kept on a replace too
        self.assertEqual([a["from"] for a in self.broker.servers.entry(FP["fresh"])["addresses"]], ["observed"])


class KeyPinnedGrants(tg.ExecGrantBase):
    def pin(self, host, key):
        self.broker._remember_host("deploy", host, 22, {"key": sshkey.public_line(key), "fingerprint": None}, "alice")

    def test_a_grant_on_one_name_covers_another_name_pinned_to_the_same_key(self):
        g = self.granted("medium")
        self.assertEqual(g["target"], [FP["nas"], "ryan"])
        self.servers.table[(ALIAS, 22)] = ti.NAS
        self.assertEqual(self.later("low", "uptime", host=ALIAS).status, "pending")    # not pinned yet: asks
        for r in self.broker._by_id.values():
            r.status = "expired" if r.status == "pending" else r.status
        self.pin(ALIAS, ti.NAS)
        self.assertEqual(self.later("low", "uptime", host=ALIAS).status, "approved")

    def test_and_nothing_after_the_pin_is_replaced(self):
        self.granted("medium")
        self.servers.table[(ALIAS, 22)] = ti.NAS
        self.pin(ALIAS, ti.NAS)
        self.assertEqual(self.later("low", "uptime", host=ALIAS).status, "approved")
        # the server is rekeyed and a human replaces the pin: same name, another key, the grant covers nothing
        self.servers.table[(ALIAS, 22)] = ti.FRESH
        self.broker._remember_host("deploy", ALIAS, 22, {"key": sshkey.public_line(ti.FRESH), "fingerprint": None},
                                   "alice", replace=True, expect_fp=FP["nas"])
        req = self.later("low", "uptime", host=ALIAS)
        self.assertEqual(req.status, "pending")
        self.assertNotIn("host_state", req.spec)                        # pinned: only the grant's key differs
        self.assertEqual(req.spec["host_fp"], FP["fresh"])


if __name__ == "__main__":
    unittest.main()
