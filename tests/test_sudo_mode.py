"""Request mode `sudo`: a root helper asks the broker before running a command as root.

The properties: off by default and only for clients on `sudo.clients`; always HIGH by code
whatever a model says about its description; decided only by a human on the approval page or an approver app (never a
policy, credential grant, Always or notification button; a root grant the human made for that machine is in
test_sudo_grants.py); the approval carries no value, only {"approved": true}, delivered once;
the audit log keeps the command's words and nothing else.
"""
import _fast  # noqa: F401  (test-only: prompt server shutdown, fake-clock helpers)
import hashlib
import json
import os
import re
import shutil
import subprocess
import sys
import time
import unittest

sys.path.insert(0, os.path.dirname(__file__))
sys.path.insert(0, os.path.join(os.path.dirname(__file__), ".."))
import test_e2e as t  # noqa: E402
import test_grants as tg  # noqa: E402
from test_client_rules import ClientMixin  # noqa: E402
from secret_broker import destguard as _destguard  # noqa: E402
_destguard.allow_loopback_for_tests()   # test stubs live on 127.0.0.1; no config key does this
from secret_broker import sudomode  # noqa: E402
from secret_broker.notify import FakeNotifier  # noqa: E402

ARGV = ["/usr/bin/systemctl", "restart", "nginx"]


class LowRatingModel:
    """An analyzer that describes the command and rates it LOW: the description is kept, the rating is not."""

    def analyze(self, mode, names, spec, guidance=None):
        self.modes = getattr(self, "modes", []) + [mode]
        return {"summary": "Restarts the nginx service", "risk": "low", "cost": None, "summary_source": "model",
                "summary_reason": None, "summary_rule": None, "summary_model": "test-model"}

    summarize = analyze


class SudoBase(ClientMixin, tg.Base):
    """A broker with sudo enabled for one enrolled client (`helper`) and one that is not (`other`)."""

    def setUp(self):
        super().setUp()
        self.helper = self.mk("root-helper")
        self.other = self.mk("someone-else")
        self.broker.summarizer = LowRatingModel()
        self.enable()

    def enable(self, **kw):
        self.broker.sudo_cfg = sudomode.parse_config({"enabled": True, "clients": [self.helper.id], **kw})

    def ask(self, c=None, **body):
        body = {"mode": "sudo", "argv": ARGV, "cwd": "/home/ryan", "invoker": "ryan", **body}
        return self.api("POST", "/v1/requests", body, key=(c or self.helper).secret)

    def pending(self, **body):
        code, b = self.ask(**body)
        self.assertEqual(code, 202, b)
        return json.loads(b)["id"]

    def result_now(self, rid, wait=0):
        _, b = self.api("GET", f"/v1/requests/{rid}?wait={wait}", key=self.helper.secret)
        return json.loads(b)

    def result(self, rid):
        return self.result_now(rid, wait=3)


class Sudo(SudoBase):
    def test_off_by_default(self):
        self.broker.sudo_cfg = sudomode.parse_config(None)
        code, b = self.ask()
        self.assertEqual(code, 403, b)
        self.assertEqual(self.notifier.sent, [])

    def test_disabled_refuses_even_a_listed_client(self):
        # enabled=false must stand on its own: not only "nobody is listed"
        self.broker.sudo_cfg = sudomode.parse_config({"enabled": False, "clients": [self.helper.id]})
        code, b = self.ask()
        self.assertEqual(code, 403, b)
        self.assertIn("disabled", b)

    def test_only_listed_clients(self):
        for key in (self.other.secret, t.KEY):
            code, b = self.api("POST", "/v1/requests", {"mode": "sudo", "argv": ARGV}, key=key)
            self.assertEqual(code, 403, b)
        self.assertEqual(self.notifier.sent, [])
        self.assertTrue(self.events("rejected"))

    def test_high_risk_whatever_the_model_says_and_no_auto_approval(self):
        rid = self.pending()
        self.assertEqual(self.result_now(rid)["status"], "pending")
        a = self.events("assessed")[-1]
        self.assertEqual(a["risk"], "high")
        self.assertEqual(a["model"], "low")
        self.assertEqual(self.events("approved"), [])
        self.assertEqual(len(self.notifier.sent), 1)

    def test_notification_shows_the_command_and_offers_no_buttons(self):
        self.pending()
        n = self.notifier.notifications[0]
        self.assertIn("systemctl restart nginx", n.text)
        self.assertIn("Restarts the nginx service (unverified)", n.text)
        self.assertLess(n.text.index("systemctl restart nginx"), n.text.index("Restarts the nginx"))   # command first
        self.assertEqual(n.actions, [])
        self.assertIsNone(n.action_token)

    def test_a_notification_that_could_carry_buttons_carries_deny_only(self):
        # the default fake offers no buttons at all, which would hide a missing protection. The quick prompt: a
        # notification never approves a root command, but may deny it
        self.broker.notifier = FakeNotifier(supports_actions=("approve", "deny"))
        rid = self.pending()
        req = self.broker._by_id[rid]
        self.assertEqual([a.id for a in req.notification.actions], ["deny"])
        self.assertEqual(req.offered, frozenset({"deny"}))
        tok = self.broker.notifier.sent[0]["context"]["action_token"]
        self.assertEqual(self.broker.decide_via("push", rid, "approve", "u", token=tok)[0], 403)
        self.assertEqual(req.status, "pending")
        self.assertEqual(self.broker.decide_via("push", rid, "deny", "u", token=tok)[0], 200)
        self.assertEqual(req.status, "denied")

    def test_even_a_valid_looking_action_token_cannot_decide_it(self):
        # the second layer: suppose a token existed anyway, the push and HA channels still refuse it
        self.broker.notifier = FakeNotifier(supports_actions=("approve", "deny"))
        rid = self.pending()
        req = self.broker._by_id[rid]
        token = "t" * 32
        req.action_hash = hashlib.sha256(token.encode()).digest()
        req.offered = frozenset({"approve", "deny"})
        for channel in ("push", "ha"):
            self.assertEqual(self.broker.decide_via(channel, rid, "approve", "u", token=token), (403, None), channel)
        self.assertEqual(req.status, "pending")

    def test_approval_is_a_bare_flag_delivered_once(self):
        rid = self.pending()
        status, _, _ = self.decide(rid, "approve")
        self.assertIn(status, (200, 302, 303))
        got = self.result(rid)
        self.assertEqual(got, {"status": "approved", "approved": True})
        self.assertEqual(self.result(rid), {"status": "released"})
        self.assertEqual(self.events("approved")[-1]["via"], "user")

    def test_denial_is_final(self):
        rid = self.pending()
        self.decide(rid, "deny")
        self.assertEqual(self.result(rid)["status"], "denied")

    def test_grants_and_always_cannot_cover_it(self):
        rid = self.pending()
        for decision in ("approve_grant_5", "approve_always"):
            self.decide(rid, decision)
            self.assertEqual(self.result_now(rid)["status"], "pending", decision)
        self.assertEqual(self.events("approved"), [])
        # the only grant a root command offers is a root grant, offered as the risk kind (tests/test_sudo_grants.py)
        self.assertEqual(self.broker.grant_kinds(self.broker._by_id[rid])[0], ["risk"])
        self.assertEqual(self.broker.always_kinds(self.broker._by_id[rid])[0], [])
        self.assertFalse(self.broker.always_allow_eligibility(self.broker._by_id[rid])[0])

    def test_audit_keeps_the_command_words_only(self):
        code, _ = self.ask(argv=ARGV + ["x" * 5000])    # over the limit: nothing is requested or logged
        self.assertEqual(code, 400)
        self.assertEqual(self.events("requested"), [])
        rid = self.pending()
        ev = self.events("requested")[-1]
        self.assertEqual((ev["argv"], ev["cwd"], ev["invoker"], ev["target_user"]),
                         (ARGV, "/home/ryan", "ryan", "root"))
        self.assertEqual(ev["id"], rid)
        self.assertEqual(ev["names"], [])

    def test_bad_requests_are_refused(self):
        for body in ({"argv": []}, {"argv": ""}, {"argv": [""]}, {"argv": "ls"}, {"argv": ["ls", 3]}, {"argv": ["a\x00b"]},
                     {"argv": ["a‮b"]}, {"user": "bob"}, {"cwd": "relative"}, {"names": ["svc"]},
                     {"invoker": "Not A User"}):
            code, b = self.ask(**body)
            self.assertEqual(code, 400, (body, b))
        self.assertEqual(self.notifier.sent, [])

    def test_per_client_pending_cap(self):
        self.enable(max_pending_per_client=2)
        self.pending()
        self.pending()
        code, b = self.ask()
        self.assertEqual(code, 403, b)

    def test_another_client_cannot_read_the_answer(self):
        rid = self.pending()
        self.decide(rid, "approve")
        _, b = self.api("GET", f"/v1/requests/{rid}", key=self.other.secret)
        self.assertNotIn("approved", json.loads(b))

    def test_pages_render_the_card_the_link_page_and_history(self):
        rid = self.pending(argv=["/bin/echo", "two words", "caf\u00e9"])
        nonce = self.broker._by_id[rid].nonce
        for path in ("/", f"/a/{nonce}"):
            status, body = self.get(path)
            self.assertEqual(status, 200, path)
            self.assertIn("Run as root", body)
            self.assertIn("&#x27;two words&#x27;", body)         # one argument, quoted: not two
            self.assertIn("&lt;U+00E9&gt;", body)               # non-ASCII is never shown as itself
            # only a root grant (every root command from this machine, tests/test_sudo_grants.py), never an Always
            self.assertEqual(set(re.findall(r"approve_grant_([a-z]+)_", body)), {"risk"})
            self.assertNotIn("approve_always", body)
            self.assertNotIn("client_always", body)
        self.decide(rid, "approve")
        status, body = self.get("/?view=all")
        self.assertEqual(status, 200)
        self.assertIn("run as root", body)

    def test_newlines_and_tabs_are_made_visible_everywhere_the_command_is_shown(self):
        # to a shell the newline separates two commands; rendered as a space it would look like one
        rid = self.pending(argv=["/bin/sh", "-c", "echo hi\nrm /x\tz"])
        nonce = self.broker._by_id[rid].nonce
        for path in ("/", f"/a/{nonce}"):
            _, body = self.get(path)
            self.assertIn("&lt;U+000A&gt;", body, path)
            self.assertIn("&lt;U+0009&gt;", body, path)
            self.assertIn("Contains a newline or tab", body, path)
            self.assertNotIn("echo hi\nrm", body, path)
        text = self.notifier.sent[0]["message"]
        self.assertIn("echo hi<U+000A>rm /x<U+0009>z", text)
        self.assertNotIn("\nrm", text)
        self.decide(rid, "approve")
        _, hist = self.get("/?view=all")
        self.assertIn("&lt;U+000A&gt;", hist)

    def test_the_history_detail_shows_the_command_and_cwd(self):
        rid = self.pending(argv=["/bin/sh", "-c", "echo a\nb"])
        self.decide(rid, "approve")
        self.result(rid)
        status, body = self.get(f"/request/{rid}")
        self.assertEqual(status, 200)
        self.assertIn("run a command as root", body)
        self.assertIn("/bin/sh -c", body)                    # the command itself, not only its label
        self.assertIn("echo a&lt;U+000A&gt;b", body)         # the newline is visible, as everywhere else
        self.assertIn("/home/ryan", body)                    # the directory
        self.assertIn("Asked by local user", body)

    def test_a_long_command_says_how_much_of_it_the_detail_page_keeps(self):
        words = [f"longword{i}" for i in range(40)]
        rid = self.pending(argv=["/bin/echo", *words])
        self.decide(rid, "approve")
        self.result(rid)
        body = self.get(f"/request/{rid}")[1]
        self.assertIn("41 words in all", body)
        self.assertIn("longword28", body)
        kept = body.split("<h3>Full command")[0]
        self.assertNotIn("longword29", kept)       # history keeps the first 30 words, /bin/echo included
        self.assertIn("longword39", body)          # the request details keep the whole command

    def test_html_in_a_command_is_escaped_on_every_page(self):
        evil = "<script>alert(1)</script>"
        rid = self.pending(argv=["/bin/echo", evil], cwd="/home/ryan")
        nonce = self.broker._by_id[rid].nonce
        pages = {"/": self.get("/")[1], f"/a/{nonce}": self.get(f"/a/{nonce}")[1]}
        self.decide(rid, "approve")
        self.result(rid)
        pages["/?view=all"] = self.get("/?view=all")[1]
        pages[f"/request/{rid}"] = self.get(f"/request/{rid}")[1]
        for path, body in pages.items():
            self.assertNotIn(evil, body, path)
            self.assertIn("&lt;script&gt;", body, path)

    def test_creating_one_directly_with_credential_names_is_refused(self):
        with self.assertRaises(ValueError):
            self.broker.create("sudo", ["svc"], {"argv": ARGV}, "ryan@box", client={
                "id": self.helper.id, "name": "root-helper"})

    def test_config_is_validated(self):
        for bad in ({"enabled": "yes"}, {"clients": ["legacy"]}, {"clients": "c-1a2b3c4d"},
                    {"ttl_s": 5}, {"nope": 1}, [], {"max_pending_per_client": 0},
                    {"max_pending_per_client": 21}, {"max_pending_per_client": "3"},
                    {"max_pending_per_client": True}):
            with self.assertRaises(ValueError):
                sudomode.parse_config(bad)


ROOT = os.path.join(os.path.dirname(os.path.abspath(__file__)), "..")
FIXTURES = os.path.join(ROOT, "tests", "fixtures", "sudo")


def fixture(name):
    with open(os.path.join(FIXTURES, name)) as f:
        return json.load(f)


class Contract(SudoBase):
    """The wire fixtures shared with the Rust crates (tests/fixtures/sudo/) match this broker."""

    def test_the_request_fixture_is_accepted_and_the_answers_have_the_fixture_shape(self):
        code, b = self.api("POST", "/v1/requests", fixture("request.json"), key=self.helper.secret)
        self.assertEqual(code, 202, b)
        created, want = json.loads(b), fixture("created.json")
        # the fixture is what the Rust helpers read; the broker also tells every client the version it expects
        self.assertEqual(set(created) - {"latest_client_version"}, set(want))
        self.assertEqual((created["status"], created["error"]), (want["status"], want["error"]))
        self.assertTrue(0 < created["expires_in"] <= want["expires_in"])
        self.decide(created["id"], "approve")
        self.assertEqual(self.result(created["id"]), fixture("approved.json"))
        self.assertEqual(self.result(created["id"]), fixture("released.json"))

    def test_denied_has_the_fixture_shape(self):
        rid = json.loads(self.api("POST", "/v1/requests", fixture("request.json"), key=self.helper.secret)[1])["id"]
        self.decide(rid, "deny")
        self.assertEqual(self.result(rid), fixture("denied.json"))


@unittest.skipUnless(shutil.which("cargo"), "needs a Rust toolchain")
class SudoTickets(SudoBase):
    """`asb sudo` gets a single-use ticket with the agent's own key and the helper sends it with the request, so the
    agent's client can follow the request in its audit view. The ticket decides nothing and shows nothing else."""

    def setUp(self):
        super().setUp()
        self.agent = self.mk("agent-box")

    def ticket(self, c=None):
        code, b = self.api("POST", "/v1/sudo/ticket", {}, key=(c or self.agent).secret)
        self.assertEqual(code, 200, b)
        return json.loads(b)["ticket"]

    def audit_of(self, c, rid=None):
        q = f"?request={rid}" if rid else "?since=1h"
        code, b = self.api("GET", "/v1/audit" + q, key=c.secret)
        self.assertEqual(code, 200, b)
        return json.loads(b)["events"]

    def test_the_agent_sees_its_ticketed_request_and_the_outcome(self):
        rid = self.pending(ticket=self.ticket())
        self.decide(rid, "deny")
        evs = self.audit_of(self.agent, rid)
        kinds = [e["event"] for e in evs]
        self.assertIn("requested", kinds)
        self.assertIn("denied", kinds)
        req = next(e for e in evs if e["event"] == "requested")
        self.assertEqual((req["mode"], req["argv"]), ("sudo", ARGV))
        # the helper still sees it too, and a third client does not
        self.assertIn("requested", [e["event"] for e in self.audit_of(self.helper, rid)])
        self.assertEqual(self.audit_of(self.other, rid), [])

    def test_without_a_ticket_the_agent_sees_nothing(self):
        rid = self.pending()
        self.assertEqual(self.audit_of(self.agent, rid), [])

    def test_a_ticket_is_single_use(self):
        t = self.ticket()
        first = self.pending(ticket=t)
        second = self.pending(ticket=t)
        self.assertTrue(self.audit_of(self.agent, first))
        self.assertEqual(self.audit_of(self.agent, second), [])

    def test_an_unknown_malformed_or_expired_ticket_is_ignored_not_an_error(self):
        t = self.ticket()
        self.broker._sudo_tickets[t]["expires"] = 0
        for bad in (t, "x" * 30, "short", 7, None):
            rid = self.pending(ticket=bad)
            self.assertEqual(self.audit_of(self.agent, rid), [], bad)
            self.decide(rid, "deny")        # stay under the per-client pending cap
        self.assertEqual(self.broker._sudo_tickets, {})

    def test_a_ticket_decides_nothing(self):
        rid = self.pending(ticket=self.ticket())
        self.assertEqual(self.result_now(rid)["status"], "pending")
        self.assertEqual(self.events("approved"), [])
        # the agent's key cannot read the answer even for a request made on its behalf
        code, _ = self.api("GET", f"/v1/requests/{rid}?wait=0", key=self.agent.secret)
        self.assertNotEqual(code, 200)

    def test_a_refusal_is_shown_to_the_agent_and_names_the_client_to_add(self):
        code, b = self.ask(c=self.other, ticket=self.ticket())
        self.assertEqual(code, 403, b)
        self.assertIn(self.other.id, b)
        self.assertIn("sudo.clients", b)
        rej = [e for e in self.audit_of(self.agent) if e["event"] == "rejected"]
        self.assertEqual(len(rej), 1)
        self.assertIn("may not make sudo requests", rej[0]["reason"])
        self.assertEqual(rej[0]["mode"], "sudo")

    def test_tickets_need_sudo_on(self):
        self.broker.sudo_cfg = sudomode.parse_config(None)
        for key in (self.agent.secret, t.KEY):
            code, b = self.api("POST", "/v1/sudo/ticket", {}, key=key)
            self.assertEqual(code, 403, b)
        self.assertEqual(self.broker._sudo_tickets, {})
        self.enable()
        code, b = self.api("POST", "/v1/sudo/ticket", {}, key=t.KEY)           # any enrolled client
        self.assertEqual(code, 200, b)
        self.assertEqual([v["client"]["name"] for v in self.broker._sudo_tickets.values()], ["test-agent"])

    def test_the_ticket_store_is_capped(self):
        for _ in range(sudomode.MAX_TICKETS + 5):
            self.broker.sudo_ticket({"id": self.agent.id, "name": "agent-box"})
        self.assertEqual(len(self.broker._sudo_tickets), sudomode.MAX_TICKETS)


class RustClient(SudoBase):
    """The real Rust client (crates/asb-client, example sudo_ask) against this real broker."""
    binary = None

    @classmethod
    def setUpClass(cls):
        super().setUpClass()
        r = subprocess.run(["cargo", "build", "-q", "-p", "asb-client", "--example", "sudo_ask"], cwd=ROOT,
                           capture_output=True, text=True)
        if r.returncode:
            raise unittest.SkipTest("cargo build failed: " + r.stderr[-300:])
        cls.binary = os.path.join(ROOT, "target", "debug", "examples", "sudo_ask")

    def ask_with_rust(self, key, decision):
        env = {**os.environ, "ASB_URL": self.base, "ASB_KEY": key}
        p = subprocess.Popen([self.binary, "/usr/bin/true", "x y"], env=env, stdout=subprocess.PIPE,
                             stderr=subprocess.PIPE, text=True)
        try:
            if decision:
                end = time.time() + 15
                while time.time() < end:
                    pend = [r for r in list(self.broker._by_id.values()) if r.mode == "sudo" and r.status == "pending"]
                    if pend:
                        break
                    time.sleep(0.05)
                self.assertTrue(pend, "the Rust client never asked")
                self.assertEqual(pend[0].spec["argv"], ["/usr/bin/true", "x y"])
                self.decide(pend[0].id, decision)
            out, err = p.communicate(timeout=30)
        finally:
            p.kill()
        return p.returncode, out, err

    def test_approved(self):
        rc, out, err = self.ask_with_rust(self.helper.secret, "approve")
        self.assertEqual((rc, out.strip()), (0, "approved"), err)

    def test_denied_exits_4(self):
        rc, out, err = self.ask_with_rust(self.helper.secret, "deny")
        self.assertEqual(rc, 4, err)
        self.assertNotIn("approved", out)

    def test_a_client_not_on_the_list_is_refused_and_exits_3(self):
        rc, out, err = self.ask_with_rust(self.other.secret, None)
        self.assertEqual(rc, 3, err)
        self.assertIn("may not make sudo requests", err)
        self.assertNotIn("approved", out)


if __name__ == "__main__":
    unittest.main()
