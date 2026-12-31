"""Agent-proposed policy (`asb rules propose`): auto-approve rules, exec.readonly entries and guidance.

The safety properties: a proposal is HIGH by code with no model call, can never be auto-approved or decided from a
notification button or a token channel, shows its content only on the approval card, applies only what the human
ticked (or everything, with the reviewed Apply-all tick), stores rules where the Policies page keeps them (live, no
redeploy, matching only enrolled clients), and audits names and counts only.
"""
import _fast  # noqa: F401  (test-only: prompt server shutdown, fake-clock helpers)
import hashlib
import json
import os
import sys
import time
from unittest import mock

sys.path.insert(0, os.path.join(os.path.dirname(os.path.abspath(__file__)), ".."))
sys.path.insert(0, os.path.dirname(os.path.abspath(__file__)))
import test_guidance_proposals as gp  # noqa: E402  (module import only: no test re-collection)
import test_e2e as t  # noqa: E402
from test_client_rules import ClientMixin  # noqa: E402

from secret_broker import audit_api, autorules, execmode, rulesprop  # noqa: E402
from secret_broker.backends import BackendError  # noqa: E402
from secret_broker.broker import Broker  # noqa: E402
from secret_broker.notify import FakeNotifier  # noqa: E402

NOTE = "AGENT-NOTE-CANARY-7d1e <b>bold</b>"
GTEXT = "GUIDANCE-CANARY-3a9f: reads are low"


def rule(name="alpha reads", secret="alpha", **kw):
    return {"name": name, "mode": "http", "secret": secret, "host": "127.0.0.1", "methods": ["GET", "HEAD"],
            "path_prefix": "/api/states", **kw}


class Base(gp.Base):
    def tweak(self, cfg):
        super().tweak(cfg)
        cfg["secrets"]["sshk"] = {"vars": {"SSHK_KEY": {"item": "Sshk", "field": "private_key"}}, "ssh": True,
                                  "ssh_public_key": "ssh-ed25519 AAAAC3NzaC1lZDI1NTE5AAAAIOlx3oN8oL0R3E9Yb0T1n5r0mQ2y1xX0Q8l9b8x4k2Zq t"}
        cfg["_vault"]["Sshk"] = {"private_key": "not-a-real-key"}

    def rpropose(self, **body):
        code, out = self.api("POST", "/v1/requests", {"mode": "rules", **body})
        return code, json.loads(out)

    def one(self, **body):
        body = body or {"rules": [rule(note=NOTE)], "exec_readonly": ["qm list"],
                        "guidance": [{"name": "beta", "text": GTEXT}]}
        code, r = self.rpropose(**body)
        self.assertEqual(code, 202, r)
        return r["id"]

    def rdecide(self, rid, decision="approve", apply=(), **kw):
        return self.decide(rid, decision, apply, **kw)

    def stored(self, name="alpha"):
        return self.broker.cfg["secrets"][name].get("auto_rules") or []


class Validation(Base):
    def bad(self, needle, **body):
        code, r = self.rpropose(**body)
        self.assertEqual(code, 400, r)
        self.assertIn(needle, r["error"])
        self.assertEqual(self.broker.pending(), [])

    def test_shapes_are_checked_with_the_field_named(self):
        self.bad("1 to 150 entries")
        self.bad("rules must be a list", rules={"x": 1})
        with self.assertRaisesRegex(ValueError, "bogus is not a proposal field"):
            rulesprop.validate({"rules": [], "bogus": 1}, {}, frozenset(), lambda c: True)
        self.bad("rules[0].secret: unknown secret name", rules=[rule(secret="nope")])
        self.bad("rules[0]: name one credential", rules=[{**rule(), "secrets": ["alpha"]}])
        self.bad("rules[0].host", rules=[rule(host="Not A Host")])
        self.bad("rules[0].mode", rules=[rule(mode="guidance")])
        self.bad("rules[0].mode ssh_sign", rules=[rule(mode="ssh_sign")])
        self.bad("rules[0].mode", rules=[{**rule(), "mode": "exec"}])           # an http credential holds no exec rule
        self.bad("rules[1].name 'alpha reads' is used twice", rules=[rule(), rule()])
        self.bad("rules[0].note", rules=[rule(note="x" * 501)])
        self.bad("rules[0].note", rules=[rule(note="a\x1bb")])
        self.bad("rules[0].expiry", rules=[rule(expiry="7")])
        self.bad("rules[0].clients", rules=[rule(clients=["c-00000000"])])
        self.bad("exec_readonly[0]", exec_readonly=["qm list; rm -rf /"])
        self.bad("exec_readonly[1] is listed twice", exec_readonly=["qm list", "qm list"])
        self.bad("guidance[0].name", guidance=[{"name": "nope", "text": "x"}])
        self.bad("guidance[0]: guidance contains hidden characters", guidance=[{"name": "alpha", "text": "a​b"}])
        self.bad("1 to 150 entries", exec_readonly=["qm list"] * 0, rules=[rule(name=f"r{i}") for i in range(151)])

    def test_session_rule_hosts_must_be_allowed(self):
        self.bad("among the credential's allowed hosts",
                 rules=[{"name": "s", "mode": "http_session", "secret": "alpha", "hosts": ["evil.example.com"],
                         "methods": ["GET"], "max_ttl_s": 600, "max_calls": 10}])

    def test_internal_credentials_cannot_be_named(self):
        with mock.patch.object(Broker, "_internal_secrets", return_value=(frozenset({"alpha"}), frozenset())):
            self.bad("unknown secret name", rules=[rule()])

    def test_rules_never_auto_approve_proposals_and_config_refuses_the_mode(self):
        with self.assertRaisesRegex(ValueError, "always needs a human"):
            autorules.parse([{"name": "x", "mode": "rules", "secret": "alpha"}])

    def test_disabled_refuses(self):
        self.broker.proposals_cfg = {**self.broker.proposals_cfg, "enabled": False}
        code, r = self.rpropose(rules=[rule()])
        self.assertEqual(code, 403, r)

    def test_body_cap(self):
        code, r = self.rpropose(rules=[rule(note="x" * 500, name=f"r{i}") for i in range(149)],
                                pad="y" * rulesprop.BODY_CAP)
        self.assertEqual(code, 413)

    def test_cap_of_pending_proposals_and_a_cooldown_after_a_deny(self):
        for _ in range(rulesprop.MAX_PENDING):
            self.one(rules=[rule()])
        code, r = self.rpropose(rules=[rule()])
        self.assertEqual((code, r["error"]), (403, "too many pending rule proposals"))
        rid = self.broker.pending()[0].id
        self.rdecide(rid, "deny")
        self.settle(rid)
        code, r = self.api("POST", "/v1/requests", {"mode": "env", "names": ["alpha"], "argv": ["true"]})
        self.assertEqual(code, 202, r)                                       # no credential cooldown
        code, r = self.rpropose(rules=[rule(name="again")])
        self.assertEqual(code, 403, r)                                       # but this client waits to re-propose
        self.assertIn("your last rule proposal was denied", r["error"])
        box = ClientMixin.mk(self, "box")                                    # another client is not held back
        code, out = self.api("POST", "/v1/requests", {"mode": "rules", "rules": [rule(name="other")]}, key=box.secret)
        self.assertEqual(code, 202, out)
        cid = self.broker._by_id[rid].client["id"]
        self.broker._rules_denied_at[cid] -= rulesprop.DENY_COOLDOWN_S + 1  # the cooldown ends
        self.broker._by_id[json.loads(out)["id"]].status = "expired"
        self.assertEqual(self.rpropose(rules=[rule(name="later")])[0], 202)

    def test_an_expired_proposal_starts_no_cooldown(self):
        rid = self.one(rules=[rule()])
        self.broker._by_id[rid].expires = time.time() - 1
        self.broker.pending()
        self.assertEqual(self.rpropose(rules=[rule(name="again")])[0], 202)

    def test_a_misspelt_field_is_refused_by_name_over_the_wire(self):
        self.bad("exec_read_only is not a proposal field", rules=[rule()], exec_read_only=["qm list"])

    def test_broker_set_rule_keys_are_refused(self):
        for k, v in (("id", "abcd1234"), ("by", "ryan"), ("at", "2026-12-04T00:00:00Z"),
                     ("expires_at", "2026-12-05T00:00:00Z")):
            self.bad(f"rules[0].{k} is set by the broker", rules=[rule(**{k: v})])


EXEC = {"name": "x", "mode": "exec", "secret": "sshk", "host": "h.example.com", "account": "u"}


class Runners(Base):
    """exec.readonly entries and exec rules that would let any program follow, or rate a mutating program low."""

    def bad(self, needle, **body):
        code, r = self.rpropose(**body)
        self.assertEqual(code, 400, (body, r))
        self.assertIn(needle, r["error"])

    def test_interpreters_shells_and_wrappers_are_refused(self):
        for e in ("bash", "sh", "zsh", "/bin/bash", "python3", "python3.11", "perl", "node", "env", "xargs", "sudo",
                  "doas", "su", "nice", "nohup", "timeout", "stdbuf", "setsid", "chroot", "nsenter", "flock",
                  "watch", "ssh", "scp", "rsync", "awk", "sed", "find", "psql", "redis-cli", "sqlite3", "git"):
            with self.subTest(e):
                self.bad("runs other programs, scripts or code", exec_readonly=[e])

    def test_container_and_guest_exec_is_refused(self):
        for e in ("docker exec", "docker run", "docker compose", "kubectl exec", "pct exec", "pct enter",
                  "qm guest", "podman exec"):
            with self.subTest(e):
                self.bad("runs commands inside a guest, container or namespace", exec_readonly=[e])

    def test_mutating_programs_are_refused(self):
        for e in ("rm", "mv", "dd", "kill", "pkill", "reboot", "shutdown", "chmod", "chown", "truncate", "tee",
                  "curl", "wget", "apt-get", "mount"):
            with self.subTest(e):
                self.bad("changes or deletes things", exec_readonly=[e])

    def test_open_verbs_are_refused(self):
        for e in ("systemctl", "systemctl restart", "zfs", "zfs destroy", "qm stop", "ip addr",
                  "terraform state", "ceph health", "zpool history"):
            with self.subTest(e):
                self.bad("end the entry with a read-only verb", exec_readonly=[e])
        for e in ("docker", "qm", "ip", "kubectl", "docker --context"):                  # a subcommand that runs commands could follow
            with self.subTest(e):
                self.bad("needs its subcommand right after it", exec_readonly=[e])

    def test_an_unknown_program_is_refused(self):
        for e in ("mytool status", "date", "hostname", "route", "ifconfig", "pvesubscription"):
            with self.subTest(e):
                self.bad("the broker does not know", exec_readonly=[e])
        self.bad("makes the program act", exec_readonly=["zpool status --fix"])
        for e in ("ss -K", "ss -Kt", "sensors -s", "file -C", "ip addr show -b", "ip addr show -ba",
                  "lsblk --o", "lsblk --del", "zpool status -force", "zpool status -forc"):          # short, bundled or abbreviated
            with self.subTest(e):
                self.bad("makes the program act", exec_readonly=[e])
        for e in ("ethtool", "arp", "nvidia-smi", "nerdctl ps", "crictl ps", "docker-compose ps"):
            with self.subTest(e):
                self.assertIsNotNone(rulesprop.readonly_problem(e), e)

    def test_an_exec_rule_must_fix_a_harmless_subcommand(self):
        for argv in (["docker"], ["qm"], ["kubectl"], ["ip"], ["docker", "-H", "x"], ["pct"]):
            with self.subTest(argv):
                self.bad("needs its subcommand right after it", rules=[{**EXEC, "argv": argv}])
        for argv in (["ip", "netns"], ["ip", "vrf"], ["ip", "net"], ["ip", "netn"], ["docker", "compose"],
                     ["docker", "compose", "exec"], ["docker", "service"], ["kubectl", "apply"]):
            with self.subTest(argv):
                self.bad("so anything could follow it", rules=[{**EXEC, "argv": argv}])
        for argv in (["ip", "xfrm"], ["ip", "a"], ["docker", "image"], ["docker", "context"], ["kubectl", "edit"],
                     ["kubectl", "delete"], ["podman", "unshare"], ["qm", "agent"]):
            with self.subTest(argv):                                       # an allow list, not a deny list
                self.bad("is not a subcommand the broker knows", rules=[{**EXEC, "argv": argv}])
        for argv in (["nerdctl", "ps"], ["docker-compose", "ps"], ["crictl", "ps"], ["systemd-nspawn"]):
            with self.subTest(argv):                                       # container runners are runners
                self.bad("runs other programs", rules=[{**EXEC, "argv": argv}])
        for argv in (["docker", "ps"], ["qm", "list"], ["ip", "addr"], ["docker", "compose", "ps"]):
            with self.subTest(argv):                                       # controls
                self.assertIsNone(rulesprop.runner_problem(argv), argv)

    def test_acting_flags_are_refused(self):
        self.bad("makes the program act", exec_readonly=["lsblk --output"])

    def test_the_plans_entries_still_pass(self):
        for e in ("qm list", "qm status --verbose", "pct list", "pct status --verbose", "pvesm status",
                  "pveversion -v", "findmnt -t -o -n -l -J -D", "lsblk -f -o -J -n -l", "zfs get -H -p -o",
                  "docker compose ps -a", "systemctl status", "journalctl --no-pager"):
            with self.subTest(e):
                self.assertIsNone(rulesprop.readonly_problem(e))

    def test_exec_rules_whose_first_words_run_anything_are_refused(self):
        for argv in (["bash"], ["bash", "-c"], ["sudo", "systemctl"], ["python3", "x.py"], ["docker", "exec"],
                     ["env"], ["xargs"]):
            with self.subTest(argv):
                self.bad("rules[0].argv", rules=[{**EXEC, "argv": argv}])
        code, r = self.rpropose(rules=[{**EXEC, "argv": ["systemctl", "restart", "nginx"]}])
        self.assertEqual(code, 202, r)                                       # an explicit mutating rule is allowed

    def test_the_card_says_exec_rules_match_by_prefix_and_warns(self):
        rid = self.one(rules=[{**EXEC, "argv": ["uptime"]}, {**EXEC, "name": "y", "argv": ["systemctl", "restart"]}],
                       exec_readonly=["uptime -p"])
        code, page = self.get("/")
        self.assertIn("Runs ANY plain command that starts with these words", page)
        self.assertNotIn("Runs exactly this command over SSH", page)
        self.assertIn("Only one word is fixed: every uptime command on those hosts is covered.", page)
        self.assertIn("This program can change things on the host.", page)
        self.assertIn(rid, page)

    def test_a_script_rule_note(self):
        notes = rulesprop.rule_notes({"mode": "exec", "argv": (), "script_sha256": ("a" * 64,), "clients": ()}, {})
        self.assertIn("Runs only a script whose exact text has one of the pinned SHA-256 hashes", notes[0])


class Safety(Base):
    def test_high_by_code_no_model_and_never_auto_approved(self):
        b = self.broker
        b._default_auto_modes = ["http", "env", "guidance", "rules"]
        b.cfg["secrets"]["alpha"]["approval"] = "allow"
        b.grants.add(["alpha"], 60, "any", "legacy", "alice", "dashboard", "r")
        with mock.patch.object(Broker, "_release", side_effect=AssertionError("released")), \
                mock.patch.object(Broker, "_auto_allowed", side_effect=AssertionError("auto")), \
                mock.patch.object(Broker, "_standing_claim", side_effect=AssertionError("standing")):
            rid = self.one()
        r = b._by_id[rid]
        self.assertEqual((r.status, r.risk["level"], r.risk["model"]), ("pending", "high", None))
        self.assertEqual(self.stub.calls, [])
        self.assertEqual(self.stored(), [])
        with self.assertRaises(BackendError):
            b._release(r)

    def test_notification_has_counts_only_and_no_buttons(self):
        self.broker.notifier = FakeNotifier(supports_actions=("approve", "deny"))
        rid = self.one()
        n = self.broker._by_id[rid].notification
        self.assertEqual([a.id for a in n.actions], ["deny"])      # the quick prompt: Deny, never Approve
        self.assertEqual(self.broker.decide_via("push", rid, "approve", "u", token=n.action_token)[0], 403)
        sent = self.broker.notifier.sent
        self.assertEqual(sent[0]["message"].split("\n")[0],
                         "Policy change proposed: 1 rule, 1 read-only command, 1 guidance entry")
        for c in (NOTE, GTEXT, "api/states", "qm list"):
            self.assertNotIn(c, json.dumps(sent))

    def test_token_channels_cannot_decide(self):
        self.broker.notifier = FakeNotifier(supports_actions=("approve", "deny"))
        rid = self.one()
        for ch in ("push", "ha"):
            for decision in ("approve", "deny"):
                self.assertEqual(self.broker.decide_via(ch, rid, decision, "u", token="x" * 22, apply={0})[0], 403)
        # even a token that matches and offers Approve (none is ever issued for a proposal) cannot decide it
        req = self.broker._by_id[rid]
        req.action_hash, req.offered = hashlib.sha256(b"t" * 22).digest(), frozenset({"approve", "deny"})
        self.assertEqual(self.broker.decide_via("push", rid, "approve", "u", token="t" * 22, apply={0})[0], 403)
        self.assertEqual(self.broker._by_id[rid].status, "pending")
        self.assertEqual(self.stored(), [])

    def test_bad_decisions_change_nothing(self):
        rid = self.one()
        b = self.broker
        for kw in ({}, {"apply": set()}, {"apply": {9}}, {"apply": {0}, "always": True},
                   {"apply": {0}, "grant_minutes": 60}, {"apply": {0}, "proposal": {"expiry": "never"}},
                   {"apply": {0}, "proposal": {"expiry": "365"}}):
            self.assertEqual(b.decide_via("dashboard", rid, "approve", "alice", **kw)[0], 400, kw)
        self.assertEqual(b._by_id[rid].status, "pending")
        self.assertEqual(self.stored(), [])

    def test_csrf_and_user_are_required(self):
        rid = self.one()
        self.assertEqual(self.post("/decide", id=rid, decision="approve", apply_all="1")[0], 403)
        self.assertEqual(self.post("/decide", user="mallory", id=rid, decision="approve", apply_all="1",
                                   csrf=self.broker.csrf_token("alice"))[0], 403)
        self.assertEqual(self.stored(), [])

    def test_card_shows_scope_notes_and_escaped_agent_note(self):
        rid = self.one(rules=[rule(note=NOTE), rule(name="writes", methods=["POST"], path_prefix="/")],
                       exec_readonly=[{"entry": "journalctl --no-pager", "note": "logs"}])
        code, page = self.get("/")
        self.assertEqual(code, 200)
        self.assertIn("Policy proposal", page)
        self.assertIn("https://127.0.0.1/api/states (GET, HEAD)", page)
        self.assertIn("Can change things: POST requests are released without asking.", page)
        self.assertIn("Covers every path on the host.", page)
        self.assertIn("Any enrolled client.", page)
        self.assertNotIn("shared key", page)
        self.assertIn("This program can print file contents", page)
        self.assertIn("Agent's note (unverified): AGENT-NOTE-CANARY-7d1e &lt;b&gt;bold&lt;/b&gt;", page)
        self.assertNotIn("<b>bold</b>", page)
        self.assertIn("name=apply_all", page)
        self.assertIn("asbRAll(t)", page)                                     # the Apply-all handler is on the page
        self.assertNotRegex(page.split(rid)[1].split("</article>")[0], r"approve_always|approve_grant_")
        self.assertRegex(page, r"<input type=checkbox name='apply_0' value=1 data-gapply>")
        self.assertNotRegex(page, r"name='apply_\d' value=1 data-gapply checked")    # nothing ticked by default

    def test_audit_has_labels_and_counts_not_notes_or_text(self):
        rid = self.one()
        self.rdecide(rid, apply_all="1")
        self.settle(rid)
        text = self.all_text()
        self.assertNotIn(NOTE.split()[0], text)
        self.assertNotIn(GTEXT, text)
        prop = self.events("rules_proposed")[0]
        self.assertEqual((prop["rule_count"], prop["readonly_count"], prop["guidance_count"]), (1, 1, 1))
        self.assertEqual(prop["entry_names"], ["rule alpha: alpha reads", "exec.readonly: qm list", "guidance beta"])


class History(Base):
    def test_popover_shows_counts_and_outcomes_not_notes_or_text(self):
        rid = self.one()
        self.rdecide(rid, apply=(0, 2), rules_expiry="30")
        self.settle(rid)
        status, body = self.get(f"/request/{rid}")
        self.assertEqual(status, 200)
        self.assertIn("1 rules, 1 read-only commands, 1 guidance entries", body)
        self.assertIn("2 / 1 / 0", body)
        self.assertIn("<code>rule alpha: alpha reads</code>, applied", body)
        self.assertIn("<code>exec.readonly: qm list</code>, denied", body)
        self.assertIn("at most 30 days", body)
        for c in (NOTE.split()[0], GTEXT):
            self.assertNotIn(c, body)
        self.assertIn("policy proposal", self.get("/?fragment=1&view=all")[1])


class Apply(Base):
    def test_only_ticked_entries_apply_and_rules_are_live_and_persisted(self):
        rid = self.one(rules=[rule(scheme="http"), rule(name="beta reads", secret="beta"),
                              rule(name="alpha logs", path_prefix="/api/logbook")],
                       exec_readonly=["qm list", "pct list"], guidance=[{"name": "beta", "text": GTEXT}])
        status, _ = self.rdecide(rid, apply=(0, 2, 3, 5))
        self.assertEqual(status, 200)
        req = self.settle(rid)
        self.assertEqual(req.status, "approved")
        self.assertEqual(sorted(r["name"] for r in self.stored()), ["alpha logs", "alpha reads"])
        self.assertEqual(self.stored("beta"), [])
        self.assertEqual(self.guid("beta"), GTEXT)
        self.assertEqual(self.broker.exec_readonly_entries(), ["qm list"])
        r0 = self.stored()[0]
        self.assertEqual((r0["source"], r0["by"], r0["expires_at"]), ("ui", "alice", None))
        disk = self.disk()["secrets"]["alpha"]["auto_rules"]
        self.assertEqual(len(disk), 2)                                       # in the vault metadata, one write
        self.assertEqual(len([e for e in self.events("auto_rule_created") if e["proposal"] == rid]), 2)
        got = self.result(rid)
        self.assertEqual(got["rules"], {"applied": ["rule alpha: alpha reads", "rule alpha: alpha logs",
                                                    "exec.readonly: qm list", "guidance beta"],
                                        "denied": ["rule beta: beta reads", "exec.readonly: pct list"],
                                        "failed": []})
        # live: an enrolled client's matching request is released by the stored rule, with no human
        box = ClientMixin.mk(self, "box")
        call = {"mode": "http", "names": ["alpha"], "method": "GET",
                "url": f"http://127.0.0.1:{self.up.server_address[1]}/api/states/x"}
        code, body = self.api("POST", "/v1/requests", call, key=box.secret)
        self.assertEqual(code, 202, body)
        hits = [e for e in self.events("approved") if e.get("decision_source") == "ui_rule"]
        self.assertEqual([(e["rule_name"], e["id"]) for e in hits], [("alpha reads", json.loads(body)["id"])])
        code, body = self.api("POST", "/v1/requests", call)                  # the harness's test-agent: any client
        self.assertEqual(code, 202, body)
        self.assertEqual(len([e for e in self.events("approved") if e.get("decision_source") == "ui_rule"]), 2)

    def test_apply_all_tick_applies_everything(self):
        rid = self.one()
        status, _ = self.rdecide(rid, apply_all="1")
        self.assertEqual(status, 200)
        self.settle(rid)
        self.assertEqual(len(self.stored()), 1)
        self.assertEqual(self.guid("beta"), GTEXT)
        self.assertIn("qm list", self.broker.exec_readonly_entries())
        self.assertEqual(self.result(rid)["rules"]["denied"], [])

    def test_expiry_as_proposed_or_shorter_never_longer(self):
        rid = self.one(rules=[rule(expiry="90"), rule(name="b", expiry="never"), rule(name="c", expiry="30")],
                       exec_readonly=[{"entry": "pct list", "expiry": "never"}])
        self.rdecide(rid, apply_all="1", rules_expiry="30")
        self.settle(rid)
        now = time.time()
        for r in self.stored():
            left = autorules.sshrules.to_epoch(r["expires_at"]) - now
            self.assertTrue(29 * 86400 < left <= 30 * 86400 + 5, (r["name"], left))
        rid = self.one(rules=[rule(name="f", expiry="30")])
        self.rdecide(rid, apply_all="1", rules_expiry="90")                # the human's choice never lengthens
        self.settle(rid)
        f = next(r for r in self.stored() if r["name"] == "f")
        self.assertTrue(29 * 86400 < autorules.sshrules.to_epoch(f["expires_at"]) - now <= 30 * 86400 + 5)
        d = self.broker.readonly_store.items[0]
        self.assertTrue(d["expires_at"])
        rid = self.one(rules=[rule(name="d", expiry="90"), rule(name="e")])
        self.rdecide(rid, apply_all="1")
        self.settle(rid)
        by = {r["name"]: r["expires_at"] for r in self.stored()}
        self.assertIsNone(by["e"])
        self.assertTrue(89 * 86400 < autorules.sshrules.to_epoch(by["d"]) - now <= 90 * 86400 + 5)

    def test_duplicate_name_fails_that_entry_and_others_apply(self):
        rid = self.one(rules=[rule()])
        self.rdecide(rid, apply_all="1")
        self.settle(rid)
        rid = self.one(rules=[rule(), rule(name="other")])
        self.rdecide(rid, apply_all="1")
        req = self.settle(rid)
        self.assertEqual(self.result(rid)["rules"]["failed"], ["rule alpha: alpha reads"])
        self.assertEqual(req.gclasses, {"rule alpha: alpha reads": "duplicate_name"})
        self.assertEqual(self.result(rid)["rules"]["reasons"], {"rule alpha: alpha reads": "a rule with that name exists"})
        self.assertEqual(sorted(r["name"] for r in self.stored()), ["alpha reads", "other"])

    def test_vault_write_failure_fails_the_credentials_rules(self):
        rid = self.one(rules=[rule(), rule(name="beta reads", secret="beta")])
        real = self.broker.backend.set_meta

        def flaky(item, meta):
            if item == "Alpha":
                raise BackendError("boom")
            return real(item, meta)
        with mock.patch.object(self.broker.backend, "set_meta", side_effect=flaky):
            self.rdecide(rid, apply_all="1")
            self.settle(rid)
        res = self.result(rid)["rules"]
        self.assertEqual((res["applied"], res["failed"]), (["rule beta: beta reads"], ["rule alpha: alpha reads"]))
        self.assertEqual(self.stored(), [])

    def test_a_backend_that_cannot_store_metadata_fails_the_rules(self):
        rid = self.one()
        with mock.patch.object(type(self.broker.backend), "capabilities", frozenset()):
            self.rdecide(rid, apply_all="1")
            self.settle(rid)
        self.assertEqual(self.result(rid)["rules"]["failed"][0], "rule alpha: alpha reads")
        self.assertEqual(self.stored(), [])

    def test_a_session_rule_whose_host_was_removed_before_the_decision_fails(self):
        srule = {"name": "s", "mode": "http_session", "secret": "alpha", "hosts": ["127.0.0.1"], "methods": ["GET"],
                 "max_ttl_s": 600, "max_calls": 10}
        rid = self.one(rules=[srule, rule()])
        self.broker.cfg["secrets"]["alpha"]["allowed_hosts"] = ["other.example.com"]
        self.rdecide(rid, apply_all="1")
        req = self.settle(rid)
        self.assertEqual(self.result(rid)["rules"]["failed"], ["rule alpha: s"])
        self.assertEqual(req.gclasses, {"rule alpha: s": "invalid"})
        self.assertEqual([r["name"] for r in self.stored()], ["alpha reads"])

    def test_stored_rules_never_match_a_request_with_no_client(self):
        rid = self.one(rules=[rule()])
        self.rdecide(rid, apply_all="1")
        self.settle(rid)
        [r] = self.stored()
        self.assertFalse(autorules._client_ok(r, None))
        self.assertTrue(autorules._client_ok(r, {"id": "c-12345678"}))

    def test_deny_and_expiry_apply_nothing(self):
        rid = self.one()
        self.rdecide(rid, "deny")
        self.settle(rid)
        self.assertEqual(self.result(rid)["rules"]["applied"], [])
        self.broker._rules_denied_at.clear()                                 # (the cooldown is tested on its own)
        rid = self.one()
        self.broker._by_id[rid].expires = time.time() - 1
        self.broker.pending()
        self.settle(rid)
        self.assertEqual(self.result(rid)["status"], "expired")
        self.assertEqual((self.stored(), self.guid("beta"), self.broker.exec_readonly_entries()),
                         ([], "BETA-CURRENT", []))
        self.assertEqual(self.events("rules_proposal_result")[-1]["status"], "expired")

    def test_link_page_apply(self):
        rid = self.one(rules=[rule()])
        nonce = self.broker._by_id[rid].nonce
        status, body = self.post(f"/a/{nonce}", decision="approve", apply_0="1")
        self.assertEqual(status, 200, body)
        self.assertIn("Applying the selected entries", body)
        self.settle(rid)
        self.assertEqual(len(self.stored()), 1)
        self.assertEqual(self.events("decided")[0]["channel"], "link")

    def test_guidance_text_dropped_after_the_decision(self):
        rid = self.one()
        self.rdecide(rid, "deny")
        req = self.settle(rid)
        self.assertEqual([e["text"] for e in req.spec["entries"] if e["kind"] == "guidance"], [None])


class Readonly(Base):
    def test_stored_entries_rate_low_and_persist_and_can_be_removed(self):
        spec = {"command": "qm list"}
        self.assertIsNone(execmode.classify(spec, {**self.broker.exec_cfg,
                                                   "readonly": self.broker.exec_readonly_entries()})["level"])
        rid = self.one(exec_readonly=["qm list"])
        self.rdecide(rid, apply_all="1")
        self.settle(rid)
        req = type("R", (), {"spec": spec, "names": ["sshk"], "mode": "exec"})()
        a = self.broker._exec_assess(req, {})
        self.assertEqual((a["level"], a["model"]), ("low", None))
        self.assertIn("on the owner's list", a["reasons"][0])
        path = os.path.join(os.path.dirname(self.audit), "exec_readonly.json")
        with open(path) as f:
            self.assertEqual([d["entry"] for d in json.load(f)], ["qm list"])
        b2 = Broker({"approve_base_url": "https://s.example", "allowed_user": "alice"}, self.broker.backend,
                    FakeNotifier(), self.audit)
        self.assertEqual(b2.exec_readonly_entries(), ["qm list"])
        code, page = self.get("/credentials/sshk?tab=policies")
        self.assertEqual(code, 200)
        self.assertIn("Read-only commands (every SSH key)", page)
        self.assertIn("qm list", page)
        status, _ = self.post("/policies/exec_readonly/remove", secret="sshk", entry="qm list")
        self.assertEqual(status, 403)                                        # csrf
        status, page = self.post("/policies/exec_readonly/remove", secret="sshk", entry="qm list",
                                 csrf=self.broker.csrf_token("alice"))
        self.assertEqual(status, 200)
        self.assertIn("Read-only command removed", page)
        self.assertEqual(self.broker.exec_readonly_entries(), [])
        self.assertEqual(self.events("exec_readonly_removed")[0]["entry"], "qm list")
        self.assertIsNone(self.broker._exec_assess(req, {})["level"] if False else
                          execmode.classify(spec, {**self.broker.exec_cfg,
                                                   "readonly": self.broker.exec_readonly_entries()})["level"])

    def test_a_corrupt_file_starts_with_nothing(self):
        path = os.path.join(os.path.dirname(self.audit), "exec_readonly.json")
        with open(path, "w") as f:
            f.write('[{"entry": "rm -rf /"}]')
        b2 = Broker({"approve_base_url": "https://s.example", "allowed_user": "alice"}, self.broker.backend,
                    FakeNotifier(), self.audit)
        self.assertEqual(b2.exec_readonly_entries(), [])
        ev = [r for r in self.records() if r.get("event") == "exec_readonly_load_failed"][0]
        self.assertTrue(ev["moved_to"].startswith("exec_readonly.json.corrupt-"))
        aside = os.path.join(os.path.dirname(self.audit), ev["moved_to"])
        with open(aside) as f:
            self.assertIn("rm -rf", f.read())                                 # the evidence is kept
        self.assertFalse(os.path.exists(path))
        b2.readonly_store.add(["qm list"], "alice", None, "p")               # the next apply starts a new file
        with open(aside) as f:
            self.assertIn("rm -rf", f.read())
        html_ = rulesprop.section_html(b2.readonly_store, [], "t", "sshk")
        self.assertIn("could not be read at startup", html_)
        self.assertIn(ev["moved_to"], html_)

    def test_expired_entries_do_not_count(self):
        st = rulesprop.ReadonlyStore(None)
        st.add(["qm list"], "alice", 30, "p", now=0)
        self.assertEqual(st.entries(now=29 * 86400), ["qm list"])
        self.assertEqual(st.entries(now=31 * 86400), [])


RATE = "Too many requests. Slow down, vault.example.internal item 0f3a"


class RateLimited(Base):
    """A vault that rate-limits metadata writes (HTTP 429 from Vaultwarden): rule writes are spaced like guidance
    writes and retried with backoff, and a rule that still fails says why."""

    def limit(self, k, only=None):
        """set_meta raises a rate-limit error for the first k calls (of `only` item when given)."""
        real, left = self.broker.backend.set_meta, [k]
        self.calls, self.cfg_locked = [], []

        def set_meta(item, meta):
            self.calls.append((item, self.now))
            if (only is None or item == only) and left[0] > 0:
                left[0] -= 1
                raise BackendError(RATE)
            return real(item, meta)
        self.broker.backend.set_meta = set_meta
        sleep = self.broker._sleep

        def watch(d):
            self.cfg_locked.append(self.broker._cfg_lock.locked())
            sleep(d)
        self.broker._sleep = watch

    def go(self, rules):
        rid = self.one(rules=rules)
        self.rdecide(rid, apply_all="1")
        self.settle(rid)
        return rid

    def test_a_rate_limited_write_is_retried_and_the_rules_apply(self):
        self.limit(2, only="Alpha")
        rid = self.go([rule(), rule(name="alpha logs", path_prefix="/api/logbook")])
        res = self.result(rid)["rules"]
        self.assertEqual(res, {"applied": ["rule alpha: alpha reads", "rule alpha: alpha logs"], "denied": [],
                               "failed": []})
        self.assertEqual(sorted(r["name"] for r in self.stored()), ["alpha logs", "alpha reads"])
        self.assertEqual([d for d in self.sleeps if d >= 5], [5, 15])
        self.assertEqual([(e["credential"], e["error_class"], e["attempt"]) for e in self.events("auto_rule_change_retry")],
                         [("alpha", "rate_limited", 1), ("alpha", "rate_limited", 2)])
        self.assertEqual(self.events("auto_rule_change_failed"), [])
        self.assertNotIn(True, self.cfg_locked)              # never waits holding the cfg lock
        self.assertIn("auto_rule_change_retry", audit_api.HIDDEN)

    def test_still_rate_limited_after_the_retries_fails_with_the_reason(self):
        self.limit(99, only="Alpha")
        rid = self.go([rule(), rule(name="beta reads", secret="beta")])
        self.assertEqual(len([c for c in self.calls if c[0] == "Alpha"]), 4)     # 1 try + 3 retries
        got = self.result(rid)
        self.assertEqual(got["rules"], {"applied": ["rule beta: beta reads"], "denied": [],
                                        "failed": ["rule alpha: alpha reads"],
                                        "reasons": {"rule alpha: alpha reads": "rate limited"}})
        self.assertNotIn("vault.example.internal", json.dumps(got))
        f = self.events("auto_rule_change_failed")
        self.assertEqual([(x["credential"], x["error_class"], x["attempts"]) for x in f], [("alpha", "rate_limited", 4)])
        self.assertEqual(self.events("rules_proposal_result")[-1]["failed_classes"], ["rate_limited"])
        body = self.get(f"/request/{rid}")[1]
        self.assertIn("<code>rule alpha: alpha reads</code>, failed: rate limited", body)
        self.assertIn("<code>rule beta: beta reads</code>, applied", body)
        self.assertNotIn("Too many requests", body)

    def test_a_permanent_error_is_not_retried(self):
        self.limit(0)
        self.broker.backend.set_meta = mock.Mock(side_effect=BackendError("item is invalid"))
        rid = self.go([rule()])
        self.assertEqual(self.broker.backend.set_meta.call_count, 1)
        self.assertEqual(self.events("auto_rule_change_retry"), [])
        self.assertEqual(self.result(rid)["rules"]["reasons"], {"rule alpha: alpha reads": "invalid"})

    def test_writes_for_each_credential_are_spaced(self):
        self.limit(0)
        self.go([rule(), rule(name="beta reads", secret="beta")])
        times = [t for _, t in self.calls]
        self.assertEqual(len(times), 2)
        self.assertGreaterEqual(times[1] - times[0], 1.5)

    def test_asb_prints_why_an_entry_failed(self):
        self.limit(99, only="Alpha")
        path = os.path.join(os.path.dirname(self.audit), "rules.json")
        with open(path, "w") as f:
            json.dump({"rules": [rule(), rule(name="beta reads", secret="beta")]}, f)
        rc, out, err = Cli.cli_run(self, ["rules", "propose", "--file", path],
                                   human=lambda rid: self.rdecide(rid, apply_all="1"))
        self.assertEqual(rc, 0, err)
        self.assertIn("applied: rule beta: beta reads\n", out)
        self.assertIn("failed: rule alpha: alpha reads (rate limited)\n", out)


class Status(Base):
    def test_status_of_another_kind_of_request_says_so(self):
        code, out = self.api("POST", "/v1/requests", {"mode": "env", "names": ["alpha"], "argv": ["true"]})
        rid = json.loads(out)["id"]
        self.broker.decide_via("dashboard", rid, "deny", "alice")
        self.settle(rid)
        rc, out, err = Cli.cli_run(self, ["rules", "status", rid])
        self.assertEqual(rc, 3, err)
        self.assertIn("is not a rules proposal", err)


class Cli(Base):
    def test_asb_rules_propose_waits_and_prints_labels(self):
        path = os.path.join(os.path.dirname(self.audit), "rules.json")
        with open(path, "w") as f:
            json.dump({"rules": [rule()], "exec_readonly": ["qm list"]}, f)
        rc, out, err = self.cli_run(["rules", "propose", "--file", path],
                                    human=lambda rid: self.rdecide(rid, apply=(0,)))
        self.assertEqual(rc, 0, err)
        self.assertIn("applied: rule alpha: alpha reads", out)
        self.assertIn("denied: exec.readonly: qm list", out)
        rc, out, err = self.cli_run(["rules", "propose", "--file", path], human=lambda rid: self.rdecide(rid, "deny"))
        self.assertEqual(rc, 4, err)
        rc, out, err = self.cli_run(["rules", "propose", "--file", path + ".missing"])
        self.assertEqual(rc, 2, err)
        rc, out, err = self.cli_run(["rules", "propose", "--file", path, "extra"])
        self.assertEqual(rc, 2, err)

    def test_help_and_guide_describe_it(self):
        rc, out, err = self.cli_run(["help", "rules"])
        self.assertEqual(rc, 0, err)
        self.assertIn("asb rules propose --file", out)
        rc, out, err = self.cli_run(["guide"])
        self.assertIn("asb rules propose --file", out)

    def cli_run(self, args, human=None):
        import subprocess
        env = {"PATH": os.environ["PATH"], "HOME": os.path.dirname(self.audit), "SECRET_BROKER_URL": self.base, "SECRET_BROKER_KEY": t.KEY}
        p = subprocess.Popen([t.CLI, *args], env=env, stdout=subprocess.PIPE, stderr=subprocess.PIPE, text=True)
        if human is not None:
            end = time.time() + 20
            while time.time() < end and not self.broker.pending():
                time.sleep(0.05)
            if self.broker.pending():
                human(self.broker.pending()[0].id)
        out, err = p.communicate(timeout=60)
        return p.returncode, out, err


if __name__ == "__main__":
    import unittest
    unittest.main()
