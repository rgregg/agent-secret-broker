"""Host grants on remote commands (`exec`, kind `host`) and the longer wait for a remote command's approval.

A host grant is the timed allow for remote commands: every command the requesting client sends with this credential
to the same verified host key as the same account, for a chosen time (timed_grants.host_durations, default 15 min,
1 h, 4 h), whatever the command or its risk rating. Each covered run is audited with its full command. It is
revocable, ends when its client is revoked or taken off exec.clients, and there is still no Always for remote
commands. A remote command waits exec.ttl_s (default 15 minutes) for the human.
"""
import _fast  # noqa: F401  (test-only: prompt server shutdown, fake-clock helpers)
import html
import json
import os
import re
import sys
import unittest

sys.path.insert(0, os.path.dirname(__file__))
sys.path.insert(0, os.path.join(os.path.dirname(__file__), ".."))
import test_exec_grants as teg  # noqa: E402
import test_ssh_host as tsh  # noqa: E402
from secret_broker import approvalopts as aopts  # noqa: E402
from secret_broker import approver_api  # noqa: E402
from secret_broker import execmode  # noqa: E402
from secret_broker import grants as grants_mod  # noqa: E402
from secret_broker import standing  # noqa: E402

WIPE = "rm -rf /var/lib/app/cache"


class HostBase(teg.ExecGrantBase):
    def host_grant(self, minutes=60, risk="high", command=WIPE):
        g = self.granted(risk, minutes=minutes, command=command, kind="host")
        self.assertEqual(g["kind"], "host")
        return g

    def host_grants(self):
        return [g for g in self.broker.active_grants() if g["kind"] == "host"]


class Offer(HostBase):
    def test_offered_on_every_rating_with_its_own_durations_and_no_always(self):
        for risk in ("low", "medium", "high"):
            self.model.risk = risk
            rid = self.pending(command=WIPE)
            req = self.broker._by_id[rid]
            self.assertIn("host", self.broker.grant_kinds(req)[0], risk)
            self.assertFalse(self.broker.always_allow_eligibility(req)[0])
            req.status = "expired"
        self.assertEqual(self.broker.grant_kind_durations("host"), [15, 60, 240])
        self.assertEqual(self.broker.grant_kind_durations("ceiling"), [5, 15, 30, 60])

    def test_the_card_offers_it_with_its_durations_and_a_warning(self):
        self.model.risk = "high"
        rid = self.pending(command=WIPE)
        card = self.get(f"/a/{self.broker._by_id[rid].nonce}")[1]
        for m in (15, 60, 240):
            self.assertIn(f"value=approve_grant_host_client_{m}>", card)
        for m in (5, 30):
            self.assertNotIn(f"approve_grant_host_client_{m}>", card)   # not a host grant's duration
        self.assertNotIn("approve_grant_exact_client_240", card)        # the other kinds stay at 60 minutes at most
        self.assertNotIn("approve_always", card)
        self.assertIn(">Every command here</label>", card)
        self.assertIn(">4 hr</label>", card)
        text = html.unescape(card)
        self.assertIn("Approve every command on this host for 4 hr, this client only", text)
        self.assertIn("every remote command on ryan@nas.example.com with this credential, whatever the command or "
                      "its risk rating", text)
        self.assertIn("class='gwarn gwarn-host'", card)
        self.assertIn("even one rated high", text)
        self.assertNotRegex(card, r"value=host checked")                # never the default pick
        self.assertIn("There is no Always for remote commands", text)
        # a duration only a host grant has hides the other kinds' chips there
        m = re.search(r"id=(c[\w-]+)-d-(\d+) value=240", card)
        self.assertTrue(m)
        uid, i = m.groups()
        self.assertIn(f"#{uid}-d-{i}:checked~.gcov [for={uid}-k-exact]{{display:none}}", card)

    def test_not_offered_when_the_kind_is_off_or_the_host_is_not_pinned(self):
        self.broker.grants_cfg = grants_mod.parse_config({"kinds": ["exact", "ceiling", "any"]})
        self.model.risk = "high"
        rid = self.pending(command=WIPE)
        self.assertNotIn("host", self.broker.grant_kinds(self.broker._by_id[rid])[0])
        code, _ = self.broker.decide_via("dashboard", rid, "approve", "alice", grant_minutes=60, grant_kind="host")
        self.assertEqual(code, 400)                     # 60 is no longer a host duration: nothing is claimed
        self.broker.grants_cfg = grants_mod.parse_config(None)
        rid = self.pending(host="nas.example.com", port=2200)
        self.assertNotIn("host", self.broker.grant_kinds(self.broker._by_id[rid])[0])

    def test_durations_are_checked_per_kind(self):
        self.model.risk = "high"
        rid = self.pending(command=WIPE)
        for kind, minutes in (("host", 5), ("host", 30), ("exact", 240), ("any", 240)):
            code, _ = self.broker.decide_via("dashboard", rid, "approve", "alice", grant_minutes=minutes,
                                             grant_kind=kind)
            self.assertEqual(code, 400, (kind, minutes))
        self.assertEqual(self.broker._by_id[rid].status, "pending")

    def test_a_host_grant_is_made_only_from_a_remote_command(self):
        g = self.host_grant()
        self.assertEqual((g["mode"], g["target"], g["client"], g["minutes"], g["origin"]),
                         ("exec", [self.fp, "ryan"], self.agent.id, 60, "exec"))
        made = self.events("grant_created")[-1]
        self.assertEqual((made["grant_kind"], made["grant_target"], made["rule_client"]),
                         ("host", [self.fp, "ryan"], self.agent.id))
        self.assertIn("every remote command on ryan@nas.example.com", made["grant_covers"])
        self.assertIn(f"client id {self.agent.id}; expires ", made["grant_covers"])


class Coverage(HostBase):
    def test_every_later_command_on_that_server_is_approved_and_audited_with_its_command(self):
        self.host_grant(240)
        sent = len(self.notifier.sent)
        for risk, command in (("high", "rm -rf /srv/old"), ("medium", "systemctl restart nginx"), ("low", "uptime"),
                              (None, "dd if=/dev/zero of=/tmp/z bs=1M count=1")):
            req = self.later(risk, command)
            self.assertEqual(req.status, "approved", command)
            self.assertIn(req.id, self.ran)
            used = self.events("grant_used")[-1]
            self.assertEqual((used["grant_kind"], used["command"], used["grant_target"]),
                             ("host", command, [self.fp, "ryan"]))
            self.assertEqual(used["command_chars"], len(command))
        self.assertEqual(len(self.notifier.sent), sent)                 # nobody was asked

    def test_a_secret_in_a_covered_command_is_redacted_and_not_hashed(self):
        import hashlib
        self.host_grant()
        command = "curl -H 'Authorization: Bearer S3CR3TVALUE' http://localhost/x"
        self.assertEqual(self.later("high", command).status, "approved")
        used = self.events("grant_used")[-1]
        self.assertNotIn("S3CR3TVALUE", json.dumps(used))
        self.assertIn("<redacted>", used["command"])
        self.assertNotEqual(used["command_sha256"], hashlib.sha256(command.encode()).hexdigest())
        self.assertEqual(used["command_sha256"], hashlib.sha256(used["command"].encode()).hexdigest())
        self.assertEqual(used["command_chars"], len(used["command"]))

    def test_a_script_is_covered_and_audited_by_its_hash(self):
        self.host_grant()
        req = self.later("high", command=teg.ti._OMIT,
                         script={"text": "#!/bin/sh\nrm -rf /tmp/a\n", "interpreter": "sh"})
        self.assertEqual(req.status, "approved")
        used = self.events("grant_used")[-1]
        self.assertEqual(used["grant_kind"], "host")
        self.assertEqual(used["script_digest"], execmode.script_sha256(req.spec))
        self.assertNotIn("command", used)

    def test_another_account_host_key_or_client_asks(self):
        self.enable(clients=[self.agent.id, self.other.id], max_pending_per_client=20)
        self.host_grant()
        for c, body in ((None, {"user": "root"}), (self.other, {}), (None, {"host": "port.example.com", "port": 2222})):
            req = self.later("low", "uptime", c=c, **body)
            self.assertEqual(req.status, "pending", body)
            req.status = "expired"
        self.servers.table[("nas.example.com", 22)] = teg.ti.FRESH        # its host key changed
        self.assertEqual(self.later("low", "uptime").status, "pending")

    def test_it_never_covers_an_ssh_login_or_another_kind_of_use(self):
        g = self.host_grant()
        for mode, spec in (("ssh_sign", {}), ("http", {"method": "GET", "url": "https://x/"})):
            v = aopts.view(mode, spec, ["deploy"], self.agent.id, "low", tuple(g["target"]))
            self.assertEqual(aopts.covers(g, v), (False, "mode"), mode)
        login = dict(g, mode="ssh_sign")
        v = aopts.view("exec", {}, ["deploy"], self.agent.id, "low", tuple(g["target"]))
        self.assertEqual(aopts.covers(login, v), (False, "mode"))
        v = aopts.view("ssh_sign", {}, ["deploy"], self.agent.id, "high", tuple(g["target"]))
        self.assertEqual(aopts.covers(login, v), (True, None))       # a login grant covers logins there
        self.assertEqual(aopts.covers(dict(login, client="*"), v), (False, "client"))

    def test_the_operator_cap_still_applies(self):
        self.host_grant()
        self.broker.grants_cfg = {**self.broker.grants_cfg, "max_risk": "medium"}
        self.assertEqual(self.later("high", "rm -rf /srv/x").status, "pending")
        self.assertEqual(self.events("grant_skipped")[-1]["reason"], "risk")
        self.assertEqual(self.later("medium", "systemctl restart nginx").status, "approved")

    def test_it_expires(self):
        self.host_grant(15)
        self.offset += 16 * 60
        self.assertEqual(self.later("low", "uptime").status, "pending")


class Ending(HostBase):
    def assert_ended(self, reason=None):
        self.assertEqual(self.later("low", "uptime").status, "pending")
        self.assertEqual(self.host_grants(), [])
        if reason:
            (ev,) = [e for e in self.events("grant_revoked") if e.get("grant_kind") == "host"]
            self.assertEqual(ev["revoked_by"], "broker")
            self.assertIn(reason, ev["reason"])

    def test_revoked_from_the_policies_page(self):
        g = self.host_grant()
        rows = [r for r in self.broker.standing_rows() if r.get("grant_kind") == "host"]
        self.assertEqual(len(rows), 1)
        self.assertIn("every remote command on ryan@nas.example.com", rows[0]["covers"])
        self.assertIn(f"({self.agent.id})", rows[0]["covers"])
        self.assertIsNotNone(rows[0]["expires_at"])
        page = self.get("/credentials/deploy?tab=policies")[1]          # the key's Policies page lists it
        self.assertIn("every remote command on ryan@nas.example.com with this credential",
                      re.sub(r"<[^>]+>", "", html.unescape(page)))
        self.assertIn("in 60 min", page)                                  # its expiry
        self.assertIn(g["id"], page)                                      # its revoke form
        self.assertTrue(self.broker.revoke_grant(g["id"], "alice"))
        (ev,) = self.events("grant_revoked")                              # it names the host it covered
        self.assertEqual((ev["revoked_by"], ev["grant_target"]), ("alice", g["target"]))
        self.assert_ended()

    def test_revoking_the_client_ends_it(self):
        self.host_grant()
        self.broker.revoke_client(self.agent.id, "alice")
        self.assertEqual(self.host_grants(), [])

    def test_taking_the_client_off_exec_clients_ends_it_for_good(self):
        self.host_grant()
        self.enable(clients=[self.other.id], max_pending_per_client=20)
        self.assertEqual(self.host_grants(), [])
        self.enable(max_pending_per_client=20)                       # back on: nothing comes back
        self.assert_ended("exec.clients")

    def test_turning_the_kind_off_ends_it_for_good(self):
        self.host_grant()
        self.broker.grants_cfg = grants_mod.parse_config({"kinds": ["exact", "ceiling", "any", "root"]})
        self.broker.grants_cfg = grants_mod.parse_config(None)
        self.assert_ended("kinds")

    def test_a_client_set_to_never_auto_approve_ends_it(self):
        self.host_grant()
        self.broker.client_never_auto = lambda cid: True
        self.assert_ended("never auto-approve")


class Apps(HostBase):
    def test_the_apps_get_the_offer_and_the_words_and_can_make_it(self):
        self.model.risk = "high"
        rid = self.pending(command=WIPE)
        req = self.broker._by_id[rid]
        v = approver_api.request_view(self.broker, req, api=3)
        for m in (15, 60, 240):
            self.assertIn(f"grant:host:{m}", v["actions"])
        self.assertNotIn("grant:host:5", v["actions"])
        self.assertNotIn("grant:exact:240", v["actions"])
        self.assertIn("every remote command on ryan@nas.example.com", v["grant_labels"]["host"])
        self.assertIn("even one rated high", v["grant_confirm"]["host"])
        self.assertNotEqual((v["default_grant"] or "").split(":")[1:2], ["host"])   # never the default
        self.assertNotIn("always", v["actions"])
        old = approver_api.request_view(self.broker, req, api=2)
        self.assertFalse([a for a in old["actions"] if a.startswith("grant:host")])
        body = {"decision": "approve", "grant_minutes": 240, "grant_kind": "host"}
        if v.get("review"):
            body["reviewed"] = v["review"]["digest"]
            if v["review"].get("confirm"):
                body["confirmed"] = True
        code, got = approver_api.decide(self.broker, rid, body, "alice", "127.0.0.1", "jti-1")
        self.assertEqual((code, got), (200, {"ok": True}), got)
        self.assertTrue(req.done.wait(10))
        (g,) = self.host_grants()
        self.assertEqual((g["minutes"], g["channel"], g["client"]), (240, "app", self.agent.id))

    def test_history_says_which_grant_approved_it(self):
        self.assertEqual(standing.decided_by("timed", 60, "exec", "host", "host"),
                         "standing approval (60 min, every remote command on this host)")
        self.assertEqual(standing.decided_by("timed", 60, "ssh_sign", "host", "host"),
                         "standing approval (60 min, every SSH login to this host)")


class Logins(tsh.HostBase):
    """A host grant made on an SSH login (`asb ssh-agent`) with a verified server: every later login to that server
    as that account from that client, never another server."""
    host = tsh.Host()
    ssh_hosts = {"known_hosts": [host.line("web.example.com")]}

    def login_to(self, host, sid):
        code, body = self.sign(tsh.login(sid), [host.bind(sid)])
        self.assertEqual(code, 202, body)
        return self.broker._by_id[json.loads(body)["id"]]

    def test_every_login_to_that_server_is_signed_until_it_ends(self):
        req = self.login_to(self.host, tsh.SID_A)
        self.assertIn("host", self.broker.grant_kinds(req)[0])
        _, labels, confirm = self.broker.grant_texts(req)
        self.assertIn("every SSH login to deploy@web.example.com", labels["host"])
        self.assertIn("Every login this machine asks for there", confirm["host"])
        code, _ = self.broker.decide_via("dashboard", req.id, "approve", "alice", grant_minutes=240,
                                         grant_kind="host")
        self.assertEqual(code, 200)
        self.assertTrue(req.done.wait(10))
        (g,) = [g for g in self.broker.active_grants() if g["kind"] == "host"]
        self.assertEqual((g["mode"], g["target"], g["minutes"]), ("ssh_sign", [self.host.fp, "deploy"], 240))
        again = self.login_to(self.host, tsh.SID_B)
        self.assertTrue(again.done.wait(10))
        self.assertEqual(again.status, "approved")
        self.assertEqual(self.events("grant_used")[-1]["grant_kind"], "host")
        other = self.login_to(tsh.Host(), tsh.SID_B)                   # another server asks
        self.assertEqual(other.status, "pending")


class Store(unittest.TestCase):
    def store(self, path=None):
        return grants_mod.GrantStore(path, lambda *a, **k: None)

    def test_a_host_grant_is_exactly_its_shape_and_lasts_up_to_8_hours(self):
        s = self.store()
        t = ["SHA256:abc", "ryan"]
        g = s.add(["deploy"], 240, "host", "exec", "alice", "dashboard", "r1", client="c-1a2b3c4d", target=t)
        self.assertEqual((g["kind"], g["minutes"]), ("host", 240))
        self.assertEqual(s.add(["deploy"], 900, "host", "exec", "a", "d", "r", client="c-1a2b3c4d",
                               target=t)["minutes"], 480)
        self.assertEqual(s.add(["deploy"], 240, "exact", "exec", "a", "d", "r", client="c-1a2b3c4d", target=t,
                               match="sha256:x")["minutes"], 60)        # the other kinds stay at 60 minutes
        for bad in (dict(names=[]), dict(client="*"), dict(target=None), dict(mode="http"), dict(mode="*"),
                    dict(target=["SHA256:abc"])):
            a = dict(names=["deploy"], mode="exec", client="c-1a2b3c4d", target=t)
            a.update(bad)
            with self.assertRaises(ValueError, msg=bad):
                s.add(a["names"], 15, "host", a["mode"], "alice", "dashboard", "r1", client=a["client"],
                      target=a["target"])

    def test_saved_and_reloaded_and_a_widened_one_is_dropped(self):
        import tempfile
        d = tempfile.mkdtemp()
        path = os.path.join(d, "grants.json")
        s = self.store(path)
        s.add(["deploy"], 240, "host", "exec", "alice", "dashboard", "r1", client="c-1a2b3c4d",
              target=["SHA256:abc", "ryan"])
        fresh = self.store(path)
        fresh.load()
        (g,) = fresh.active()
        self.assertEqual((g["kind"], g["minutes"], g["target"]), ("host", 240, ["SHA256:abc", "ryan"]))
        data = json.load(open(path))
        data["approval_grants"][0]["client"] = "*"
        json.dump(data, open(path, "w"))
        fresh = self.store(path)
        fresh.load()
        self.assertEqual(fresh.active(), [])


class Config(unittest.TestCase):
    def test_host_durations(self):
        self.assertEqual(grants_mod.parse_config({"host_durations": [240, 30]})["host_durations"], [30, 240])
        for bad in ([], [0], [481], [15, 15], "15", [1.5], [1, 2, 3, 4, 5, 6, 7]):
            with self.assertRaises(ValueError, msg=bad):
                grants_mod.parse_config({"host_durations": bad})

    def test_exec_ttl(self):
        self.assertEqual(execmode.parse_config(None)["ttl_s"], 900)
        self.assertEqual(execmode.parse_config({"ttl_s": 1800})["ttl_s"], 1800)
        for bad in (59, 3601, "900", True):
            with self.assertRaises(ValueError, msg=bad):
                execmode.parse_config({"ttl_s": bad})


class Wait(HostBase):
    def test_a_remote_command_waits_15_minutes_and_others_keep_ttl_seconds(self):
        code, b = self.ask(command="uptime")
        self.assertEqual(code, 202)
        self.assertGreater(json.loads(b)["expires_in"], 890)
        self.assertLessEqual(json.loads(b)["expires_in"], 900)
        self.enable(ttl_s=120, max_pending_per_client=20)
        code, b = self.ask(command="df -h")
        self.assertLessEqual(json.loads(b)["expires_in"], 120)


if __name__ == "__main__":
    unittest.main()
