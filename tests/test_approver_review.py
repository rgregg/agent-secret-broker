"""Approver API level 2: every request kind can be approved in the app, after the app showed its review.

For each kind a notification button could not decide (a root command, a remote command on a pinned or an unpinned
host, a held WebSocket message, guidance and policy proposals, a plan, a WebSocket setup change), the level 2 view
carries the exact text the approval page shows and a digest; an approval must echo that digest. A level 1 app (an
older build that cannot show the text) still gets Deny only. A credential request that needs a typed value stays
deny-only in the app and names the page where the value is entered. (secret_broker/approver_review.py)
"""
import _fast  # noqa: F401  (test-only: prompt server shutdown, fake-clock helpers)
import json
import os
import sys
import types
import unittest
from unittest import mock

sys.path.insert(0, os.path.dirname(os.path.abspath(__file__)))
import test_credential_ws_request as cws  # noqa: E402
import test_exec_unpinned as tu  # noqa: E402
import test_rules_proposals as trp  # noqa: E402
import test_sudo_mode as tsm  # noqa: E402
import test_ws_sessions as tws  # noqa: E402
from plan_base import PBase  # noqa: E402
from secret_broker import approver_api, approver_review  # noqa: E402

FRAME = '{"id": 7, "type": "call_service", "domain": "light", "service": "turn_on"}'


def bare(base):
    """`base` without its own tests: its fixtures and helpers only."""
    cls = type("Bare" + base.__name__, (base,), {})
    for n in dir(base):
        if n.startswith("test"):
            setattr(cls, n, None)
    return cls


class AppMixin:
    def req_(self, rid):
        return self.broker._by_id[rid]

    def view(self, rid, api=2):
        return approver_api.request_view(self.broker, self.req_(rid), api)

    def app(self, rid, body):
        return approver_api.decide(self.broker, rid, body, "alice", "127.0.0.1", "jti-1")

    def app_approve(self, rid, **kw):
        v = self.view(rid)
        return self.app(rid, {"decision": "approve", "reviewed": v["review"]["digest"], **kw})

    def assert_app_deny(self, rid):
        """A Deny from the app (its banner or its window) reaches the broker for this kind: no review needed."""
        self.assertEqual(self.app(rid, {"decision": "deny"}), (200, {"ok": True}))
        self.assertEqual(self.req_(rid).status, "denied")
        (d,) = [e for e in self.events("decided") if e.get("id") == rid]
        self.assertEqual((d["decision"], d["channel"]), ("deny", "app"))

    def assert_reviewed_only(self, rid, confirm=False):
        """Level 1 offers Deny only; level 2 offers Approve with a review; an approval without the digest, with a
        wrong one, or (when asked) without the confirmation claims nothing."""
        self.assertEqual(self.view(rid, 1)["actions"], ["deny"])
        self.assertNotIn("review", self.view(rid, 1))
        v = self.view(rid)
        self.assertEqual(v["actions"][:2], ["deny", "approve"])
        self.assertIsNone(v["hold"])
        self.assertNotIn("approve", v["banner_actions"])            # a banner cannot show the review
        self.assertEqual(self.app(rid, {"decision": "approve"}), (400, {"ok": False}))
        self.assertEqual(self.app(rid, {"decision": "approve", "reviewed": "0" * 64}), (409, {"ok": False}))
        self.assertEqual(self.app(rid, {"decision": "approve", "reviewed": "nope"}), (400, {"ok": False}))
        self.assertEqual(self.app(rid, {"decision": "deny", "reviewed": v["review"]["digest"]}), (400, {"ok": False}))
        if confirm:
            self.assertTrue(v["review"]["confirm"])
            self.assertEqual(self.app(rid, {"decision": "approve", "reviewed": v["review"]["digest"]}),
                             (400, {"ok": False}))
        self.assertEqual(self.req_(rid).status, "pending")
        self.assertEqual([e for e in self.events("decided") if e.get("id") == rid], [])
        return v

    def assert_no_grant_without_review(self, rid):
        """Review M1: a level-3 or level-4 grant_kind, or an Always, never stands in for the `reviewed` digest."""
        offered = {a for api in (3, 4) for a in self.view(rid, api)["actions"] if a.startswith(("grant:", "always:"))}
        self.assertTrue(offered)                                    # it is offered, with a review
        self.assertTrue([a for a in offered if a.startswith("always:")])
        for a in sorted(offered):
            if a.startswith("always:"):
                body = {"decision": "approve", "always": True, "grant_kind": a.split(":")[1]}
            else:
                _, kind, m = a.split(":")
                body = {"decision": "approve", "grant_minutes": int(m), "grant_kind": kind}
            self.assertEqual(self.app(rid, body), (400, {"ok": False}), body)
        self.assertEqual(self.req_(rid).status, "pending")
        self.assertEqual(self.broker.active_grants(), [])


class Units(unittest.TestCase):
    def test_shown_makes_every_hidden_character_visible_and_keeps_lines(self):
        self.assertEqual(approver_review.shown("a\tb‮cа\nd"), "a<U+0009>b<U+202E>c<U+0430>\nd")
        self.assertEqual(approver_review.one_line("rm -rf '/a\nb'"), "rm -rf '/a<U+000A>b'")

    def test_page_text(self):
        self.assertEqual(approver_review.page_text(
            "<b>Plan</b> by x<br>a &amp;   b<pre>  keep\n  this</pre><ol><li>one</li></ol>"
            "<label><input type=checkbox> tick</label><button>Approve</button>"),
            "Plan by x\na &   b\n|   keep\n|   this\n- one\ntick")      # spaces kept as they are

    def test_page_text_never_obeys_control_characters(self):
        # security review fix 2: no character of the text is a marker; each control character is shown, so none
        # can start a line, fake the `| ` gutter, or pass for a space
        self.assertEqual(approver_review.page_text(
            "<p>ok\x03FAKE\x02S\x04B\nx\ty</p><pre>l1\x03\nl2\x04 \x02</pre>"),
            "ok<U+0003>FAKE<U+0002>S<U+0004>B<U+000A>x<U+0009>y\n| l1<U+0003>\n| l2<U+0004> <U+0002>")
        # what a form control holds is skipped whole, its <li> and <pre> included
        self.assertEqual(approver_review.page_text("<button><li>x<pre>y\nz</pre></button>w"), "w")
        # a tag inside <pre> does not end its line
        self.assertEqual(approver_review.page_text("<pre>a<div>b</div>\nc</pre>"), "| ab\n| c")

    def test_ws_loosened_compares_what_each_setup_does(self):
        lo = approver_review.ws_loosened
        ha = {"handshake": "home-assistant"}
        self.assertIn("auth/long_lived_access_token", lo(ha, {**ha, "deny_send": ["fake"]}))
        self.assertEqual(lo({**ha, "deny_send": ["a", "b"]}, {**ha, "deny_send": ["a"]}), ["b"])
        self.assertEqual(lo({**ha, "deny_send": ["a"]}, {**ha, "deny_send": ["a", "b"]}), [])
        self.assertEqual(lo({**ha, "allow_send": ["x"]}, {**ha, "allow_send": ["x", "y"]}), ["y"])
        self.assertEqual(lo({**ha, "allow_send": ["x", "y"]}, {**ha, "allow_send": ["x"]}), [])
        self.assertEqual(lo({**ha, "allow_send": ["x"]}, ha), [None])          # every other type: held -> sent
        self.assertEqual(lo(None, {**ha, "allow_send": []}), [None])          # off -> on: refused -> held
        self.assertEqual(lo(ha, None), [])                                    # turning it off

    def test_digest_covers_id_text_label_and_confirm(self):
        d = approver_review._digest
        base = d("r", "t", "Approve", None)
        self.assertEqual(len({base, d("s", "t", "Approve", None), d("r", "u", "Approve", None),
                              d("r", "t", "Run", None), d("r", "t", "Approve", "sure?")}), 5)

    def test_agent_text_cannot_forge_the_brokers_lines(self):
        self.assertEqual(approver_review.block("echo hi\nRun on safe.example as ryan"),
                         "| echo hi\n| Run on safe.example as ryan")
        self.assertEqual(approver_review.one_line("fine\n== alpha: 3 chars"), "fine<U+000A>== alpha: 3 chars")

    def test_too_long_is_held_never_clipped(self):
        class R:
            id = "r"
        rv = approver_review._ready(R(), "x" * (approver_review.MAX_TEXT + 1))
        self.assertIsNone(rv.text)
        self.assertEqual(rv.hold, approver_review.TOO_LONG)


class Sudo(AppMixin, bare(tsm.SudoBase)):
    def test_root_command_is_approved_in_the_app_after_its_review(self):
        rid = self.pending(argv=["sh", "-c", "echo a\nrm -rf /tmp/x", "café"])
        v = self.assert_reviewed_only(rid, confirm=True)
        text = v["review"]["text"]
        self.assertIn("sh -c 'echo a<U+000A>rm -rf /tmp/x' 'caf<U+00E9>'", text)    # exact, shell-quoted, visible
        self.assertIn("In directory: /home/ryan", text)
        self.assertEqual(v["review"]["approve_label"], "Run as root")
        self.assertEqual(self.app_approve(rid, confirmed=True), (200, {"ok": True}))
        self.assertEqual(self.result(rid)["status"], "approved")
        (d,) = self.events("decided")
        self.assertEqual((d["channel"], d["approver"]), ("app", "app:alice"))

    def test_no_grant_or_always_for_a_root_command(self):
        rid = self.pending()
        v = self.view(rid)
        self.assertEqual(v["actions"], ["deny", "approve"])
        dg = v["review"]["digest"]
        for extra in ({"always": True}, {"grant_minutes": 15}):
            self.assertEqual(self.app(rid, {"decision": "approve", "reviewed": dg, "confirmed": True, **extra}),
                             (400, {"ok": False}))
        self.assertEqual(self.req_(rid).status, "pending")

    def test_deny_needs_no_review(self):
        rid = self.pending()
        self.assertEqual(self.app(rid, {"decision": "deny"}), (200, {"ok": True}))
        self.assertEqual(self.result(rid)["status"], "denied")


class Exec(AppMixin, bare(tu.Unpinned)):
    def test_deny_from_the_app(self):
        self.assert_app_deny(self.pending(command="uptime"))

    def test_an_unknown_host_state_is_held(self):
        rid = self.pending(command="uptime")
        self.req_(rid).spec.update(probe="ready", host_state="something-new")
        v = self.view(rid)
        self.assertEqual((v["review"], v["actions"]), (None, ["deny"]))
        self.assertIn("not known", v["hold"])

    def test_an_expired_request_is_gone_whatever_the_decision(self):
        # expired before anything else is checked: settled for the app (404/410 both drop the row), not a 409
        rid = self.pending(command="uptime")
        req = self.req_(rid)
        req.expires = 0
        code, _ = self.app(rid, {"decision": "approve", "reviewed": "0" * 64})
        self.assertIn(code, (404, 410))
        self.assertEqual(req.status, "expired")

    def test_deny_from_the_app_on_an_unpinned_host(self):
        self.assert_app_deny(self.pending(**self.states()["changed"]))

    def test_pinned_command_shows_exactly_and_approves(self):
        rid = self.pending(command="uptime")
        self.assertEqual(self.view(rid, 1)["actions"][:2], ["deny", "approve"])       # level 1 unchanged here
        v = self.view(rid)
        self.assertIn("Run on nas.example.com as ryan", v["review"]["text"])
        self.assertIn("\nuptime\n", v["review"]["text"])
        self.assertIsNone(v["review"]["confirm"])
        self.assertEqual(self.app_approve(rid), (200, {"ok": True}))
        self.req_(rid).done.wait(10)
        self.assertEqual(self.ran, [rid])

    def test_a_script_is_shown_in_full_and_level_1_cannot_approve_it(self):
        script = "#!/bin/sh\nset -e\necho café\n"
        rid = self.pending(command=None, script={"interpreter": "sh", "text": script})
        v = self.assert_reviewed_only(rid)
        self.assertIn("\n| #!/bin/sh\n| set -e\n| echo caf<U+00E9>\n", v["review"]["text"])
        self.assertIn("SHA-256", v["review"]["text"])
        self.assertEqual(self.app_approve(rid), (200, {"ok": True}))
        self.req_(rid).done.wait(10)
        self.assertEqual(self.ran, [rid])

    def test_a_plain_command_grant_or_always_needs_the_review(self):
        rid = self.pending()                                       # a short pinned command: level 1 may approve it
        self.assert_no_grant_without_review(rid)

    def test_a_script_grant_needs_the_review(self):
        rid = self.pending(command=None, script={"interpreter": "sh", "text": "#!/bin/sh\necho hi\n"})
        self.assert_no_grant_without_review(rid)

    def test_unpinned_hosts_are_approved_once(self):
        for state in ("new", "same_key_elsewhere", "changed"):
            with self.subTest(state=state):
                rid = self.pending(**self.states()[state])
                v = self.assert_reviewed_only(rid, confirm=(state == "changed"))
                self.assertIn(self.req_(rid).spec["presented_fp"], v["review"]["text"])
                self.assertEqual(v["review"]["approve_label"], "Approve once")
                self.assertEqual(v["actions"], ["deny", "approve"])                  # no grant, no Always
                self.assertEqual(self.app_approve(rid, confirmed=state == "changed"), (200, {"ok": True}))
                self.req_(rid).done.wait(10)
                self.assertEqual(self.req_(rid).exec_choice, "once")
                self.assertIn(rid, self.ran)
                self.ran.clear()

    def test_while_the_host_key_is_checked_it_is_held_and_the_feed_notices(self):
        rid = self.pending(**self.new())
        req = self.req_(rid)
        fp = approver_api.fingerprint(self.broker)
        req.spec["probe"] = "checking"
        v = self.view(rid)
        self.assertEqual(v["actions"], ["deny"])
        self.assertIsNone(v["review"])
        self.assertIn("still being checked", v["hold"])
        self.assertNotEqual(approver_api.fingerprint(self.broker), fp)              # the app's poll wakes up
        req.spec["probe"] = "ready"
        self.assertEqual(self.view(rid)["actions"], ["deny", "approve"])


class Plan(AppMixin, bare(PBase)):
    def test_deny_from_the_app(self):
        self.assert_app_deny(self.submit()["id"])

    plans_cfg = {"allow_any_body": True}

    def test_plan_is_approved_for_its_requested_time(self):
        r = self.submit()
        rid = r["id"]
        v = self.assert_reviewed_only(rid)
        t = v["review"]["text"]
        self.assertIn("Plan requested by build-box", t)
        self.assertIn(f"GET http://127.0.0.1:{self.port}/v1/accounts, up to 5 times.", t)
        self.assertIn("task: nightly finance sync", t)
        self.assertEqual(self.app_approve(rid), (200, {"ok": True}))
        req = self.card(rid)
        req.done.wait(10)
        self.assertEqual(req.status, "approved", req.error)
        self.assertEqual(req.spec["granted_s"], req.spec["requested_s"])

    def test_pinned_values_are_shown_as_they_are(self):
        body = {"json": {"keys": ["role", "n"], "pin": {"role": "read   only"}}}
        r = self.submit(self.manifest(rules=[self.rule(method="POST", body=body)]))
        t = self.view(r["id"])["review"]["text"]
        self.assertIn('"role" must be "read   only"', t)

    def test_a_high_plan_needs_the_second_confirmation(self):
        r = self.submit(self.manifest(rules=[self.rule(body={"any": True})]))
        rid = r["id"]
        self.assertEqual(self.card(rid).spec["tier"], "high")
        v = self.assert_reviewed_only(rid, confirm=True)
        self.assertIn("Approve anyway?", v["review"]["confirm"])
        self.assertEqual(self.app_approve(rid, confirmed=True), (200, {"ok": True}))
        self.card(rid).done.wait(10)
        self.assertEqual(self.card(rid).status, "approved")


class Proposals(AppMixin, bare(trp.Base)):
    def test_deny_from_the_app(self):
        code, r = self.propose([{"name": "alpha", "text": "reads are low"}])
        self.assertEqual(code, 202, r)
        self.assert_app_deny(r["id"])

    def test_deny_a_rules_proposal_from_the_app(self):
        self.assert_app_deny(self.one())

    def test_guidance_proposal_applies_every_entry(self):
        code, r = self.propose([{"name": "alpha", "text": "reads are low"}, {"name": "beta", "text": "B2"}])
        self.assertEqual(code, 202, r)
        rid = r["id"]
        v = self.assert_reviewed_only(rid, confirm=True)            # security review fix 4: always confirmed
        t = v["review"]["text"]
        self.assertIn("Current guidance:\n| BETA-CURRENT", t)
        self.assertIn("Proposed guidance:\n| B2", t)
        self.assertEqual(v["review"]["approve_label"], "Apply all 2")
        self.assertEqual(v["review"]["confirm"],
                         "Change the risk guidance of 2 credentials? Guidance can lower ratings.")
        self.assertEqual(self.app_approve(rid, confirmed=True), (200, {"ok": True}))
        self.settle(rid)
        self.assertEqual((self.guid("alpha"), self.guid("beta")), ("reads are low", "B2"))

    def test_a_stale_guidance_entry_sends_the_human_to_the_page(self):
        code, r = self.propose([{"name": "beta", "text": "B2"}])
        self.broker.cfg["secrets"]["beta"]["guidance"] = "changed meanwhile"
        v = self.view(r["id"])
        self.assertEqual(v["actions"], ["deny"])
        self.assertIn("changed since", v["hold"])

    def racing_edit(self, name, text):
        """`_apply_guidance_entry`, with `name`'s guidance edited elsewhere just before each write: after the app's
        review was checked, before the vault write (the race security review fix 5 closes)."""
        orig = self.broker._apply_guidance_entry

        def racing(*a, **kw):
            self.broker.set_guidance(name, text, "bob")
            return orig(*a, **kw)
        return mock.patch.object(self.broker, "_apply_guidance_entry", racing)

    def test_an_app_approval_never_writes_over_guidance_edited_after_its_review(self):
        code, r = self.propose([{"name": "beta", "text": "B2"}])
        rid = r["id"]
        with self.racing_edit("beta", "EDITED"):
            self.assertEqual(self.app_approve(rid, confirmed=True), (200, {"ok": True}))
            req = self.settle(rid)
        self.assertEqual(self.guid("beta"), "EDITED")
        self.assertEqual((req.result["failed"], req.gclasses), (["beta"], {"beta": "stale"}))
        self.assertTrue([e for e in self.events("guidance_change_refused") if e.get("proposal") == rid])
        # re-review finding 2: a stale entry is not retried (a retry has no base to check)
        self.assertEqual(self.broker.retry_proposal(rid, "alice", "dashboard"), (410, 0))
        self.assertEqual(self.guid("beta"), "EDITED")

    def test_an_app_approved_policy_proposal_never_writes_over_edited_guidance(self):
        rid = self.one()
        with self.racing_edit("beta", "EDITED"):
            self.assertEqual(self.app_approve(rid, confirmed=True), (200, {"ok": True}))
            req = self.settle(rid)
        self.assertEqual(self.guid("beta"), "EDITED")
        self.assertEqual(len(req.result["failed"]), 1)
        self.assertEqual([x["name"] for x in self.stored()], ["alpha reads"])     # the other entries still apply

    def test_a_page_approval_still_applies_an_entry_the_human_ticked_over_a_changed_text(self):
        code, r = self.propose([{"name": "beta", "text": "B2"}])
        self.broker.set_guidance("beta", "EDITED", "bob")
        self.assertEqual(self.broker.decide_via("dashboard", r["id"], "approve", "alice", apply=[0])[0], 200)
        self.settle(r["id"])
        self.assertEqual(self.guid("beta"), "B2")

    def test_a_409_and_a_guidance_change_wake_the_apps_poll(self):
        code, r = self.propose([{"name": "beta", "text": "B2"}])
        rid = r["id"]
        feed = approver_api.AppFeed()
        with mock.patch.object(self.broker, "approver", types.SimpleNamespace(feed=feed)):
            v0 = feed.version
            self.assertEqual(self.app(rid, {"decision": "approve", "reviewed": "0" * 64, "confirmed": True}),
                             (409, {"ok": False}))
            self.assertEqual(feed.version, v0 + 1)
            self.broker.set_guidance("beta", "EDITED", "bob")
            self.assertEqual(feed.version, v0 + 2)
            v = self.view(rid)
        self.assertIsNone(v["review"])
        self.assertIn("changed since the agent proposed", v["hold"])

    def test_agent_notes_stay_on_one_line(self):
        rid = self.one(rules=[trp.rule(note="ok\nApply all applies nothing")], note="top\n== beta: 1 chars")
        t = self.view(rid)["review"]["text"]
        self.assertIn("Agent's note (unverified): top<U+000A>== beta: 1 chars", t)
        self.assertNotIn("\nApply all applies nothing", t)
        self.assertNotIn("\n== beta: 1 chars", t)

    def env_rule(self, *argv):
        return {"name": "runs it", "mode": "env", "secret": "alpha", "argv": ["python3", *argv]}

    def test_env_rule_words_with_control_characters_are_refused(self):
        # security review fix 2: what is approved is read as text, so it may not hold a character that is not
        for bad in ("ok\x03FAKE\x02SPACE\x04BAR", "a\nb", "a\tb", "a\x1bb", "a\u200bb", "a\u202eb"):
            with self.subTest(word=bad):
                code, r = self.rpropose(rules=[self.env_rule(bad)])
                self.assertEqual(code, 400, r)

    def test_env_rule_spaces_are_shown_as_they_are(self):
        rid = self.one(rules=[self.env_rule("a   b", " c ")])
        t = self.view(rid)["review"]["text"]
        self.assertIn('"argv": ["python3", "a   b", " c "]', t)          # Stored as: exactly what is stored
        self.assertNotIn('"a b"', t)

    def test_rules_proposal_applies_every_entry(self):
        rid = self.one()
        v = self.assert_reviewed_only(rid, confirm=True)            # security review fix 4: always confirmed
        t = v["review"]["text"]
        for frag in ("alpha reads", "/api/states", "qm list", trp.GTEXT, "AGENT-NOTE-CANARY-7d1e <b>bold</b>"):
            self.assertIn(frag, t)
        self.assertNotIn("Apply this one", t)
        self.assertEqual(v["review"]["confirm"], "Apply all 3: 1 rule, 1 read-only command, 1 guidance entry, "
                                                 "2 never expiring? They change what agents may do without asking you.")
        self.assertEqual(self.app_approve(rid, confirmed=True), (200, {"ok": True}))
        req = self.settle(rid)
        self.assertEqual(req.status, "approved")
        self.assertEqual([x["name"] for x in self.stored()], ["alpha reads"])
        self.assertEqual(self.broker.exec_readonly_entries(), ["qm list"])
        self.assertEqual(self.guid("beta"), trp.GTEXT)


class Credential(AppMixin, bare(cws.Base)):
    def events(self, name):
        return super().events(name)

    def test_deny_from_the_app(self):
        self.assert_app_deny(self.ask()["id"])                  # a value request: Deny, never Approve
        self.assert_app_deny(self.ws_change(cws.HA)["id"])

    def test_a_value_request_opens_the_entry_page(self):
        r = self.ask()
        v = self.view(r["id"])
        self.assertEqual(v["actions"], ["deny"])
        self.assertIsNone(v["review"])
        self.assertTrue(v["entry_url"].endswith(f"/credential/{r['id']}"))
        self.assertEqual(self.app(r["id"], {"decision": "approve"}), (400, {"ok": False}))
        self.assertEqual(self.app(r["id"], {"decision": "approve", "reviewed": "0" * 64}), (400, {"ok": False}))
        self.assertIsNone(self.view(r["id"], 1).get("entry_url"))

    def test_a_widening_websocket_setup_needs_the_second_confirmation(self):
        # security review fix 4: dropping the allow list (or adding to it) is asked twice, and enforced here
        for ws in (cws.HA, {**cws.HA, "allow_send": ["get_states", "ping", "call_service"]}):
            with self.subTest(ws=ws):
                self.set_svc_meta(ws={**cws.HA, "allow_send": ["get_states", "ping"]})
                rid = self.ws_change(ws)["id"]
                v = self.assert_reviewed_only(rid, confirm=True)
                self.assertIn("Apply it anyway?", v["review"]["confirm"])
                self.assertEqual(self.app_approve(rid, confirmed=True), (200, {"ok": True}))
                self.settle(rid)
                self.assertEqual(self.svc_meta()["ws"], ws)
        self.set_svc_meta(ws={**cws.HA, "allow_send": ["get_states", "ping"]})
        rid = self.ws_change({**cws.HA, "allow_send": ["get_states"]})["id"]      # a narrowing: asked once
        self.assertIsNone(self.view(rid)["review"]["confirm"])

    def test_a_setup_that_sends_everything_needs_the_second_confirmation(self):
        self.set_svc_meta(ws=cws.HA)
        rid = self.ws_change({**cws.HA, "deny_send": []})["id"]
        v = self.assert_reviewed_only(rid, confirm=True)
        self.assertIn("auth/long_lived_access_token", v["review"]["confirm"])

    def test_a_dummy_deny_send_entry_cannot_skip_the_second_confirmation(self):
        # re-review finding 1: one made-up blocked type replaces the preset's blocks, which then go without asking
        self.set_svc_meta(ws=cws.HA)
        rid = self.ws_change({**cws.HA, "deny_send": ["totally_fake_noop"]})["id"]
        v = self.assert_reviewed_only(rid, confirm=True)
        self.assertIn("auth/long_lived_access_token", v["review"]["confirm"])
        self.assertEqual(self.app_approve(rid), (400, {"ok": False}))          # enforced, not only shown
        self.assertEqual(self.app_approve(rid, confirmed=True), (200, {"ok": True}))

    def test_dropping_a_blocked_type_cannot_skip_the_second_confirmation(self):
        self.set_svc_meta(ws={**cws.HA, "deny_send": ["supervisor/api", "config/auth/create"]})
        rid = self.ws_change({**cws.HA, "deny_send": ["supervisor/api"]})["id"]
        v = self.assert_reviewed_only(rid, confirm=True)
        self.assertIn("config/auth/create", v["review"]["confirm"])
        self.assertNotIn("supervisor/api", v["review"]["confirm"])

    def test_blocking_one_more_type_is_asked_once(self):
        self.set_svc_meta(ws={**cws.HA, "deny_send": ["supervisor/api"]})
        rid = self.ws_change({**cws.HA, "deny_send": ["supervisor/api", "x/y"]})["id"]
        self.assertIsNone(self.view(rid)["review"]["confirm"])

    def test_a_websocket_setup_change_is_applied_from_the_app(self):
        r = self.ws_change(cws.HA)
        rid = r["id"]
        v = self.assert_reviewed_only(rid, confirm=True)       # Off -> on lets messages through: asked twice
        self.assertIn("every other message type", v["review"]["confirm"])
        self.assertIn("Now: Off", v["review"]["text"])
        self.assertIn("Home Assistant preset", v["review"]["text"])
        self.assertEqual(v["review"]["approve_label"], "Apply this setup")
        self.assertIsNone(v["entry_url"])
        self.assertEqual(self.app_approve(rid, confirmed=True), (200, {"ok": True}))
        self.settle(rid)
        self.assertEqual(self.result(rid)["status"], "approved")
        self.assertEqual(self.svc_meta()["ws"], cws.HA)


class WsMessage(AppMixin, bare(tws.AllowSend)):
    def test_deny_from_the_app(self):
        sid = self.wopen(cred="haread")
        self.assert_app_deny(self.hold(sid, FRAME))

    def test_held_message_is_shown_whole_and_sent_once(self):
        sid = self.wopen(cred="haread")
        rid = self.hold(sid, FRAME)
        v = self.assert_reviewed_only(rid)
        self.assertIn('"service": "turn_on"', v["review"]["text"])
        self.assertEqual(v["review"]["approve_label"], "Send once")
        self.assertEqual(v["actions"], ["deny", "approve", "grant:5", "grant:15", "grant:30", "grant:60"])  # up to its rating
        self.assertEqual(self.app_approve(rid), (200, {"ok": True}))
        self.req_(rid).done.wait(10)
        self.assertEqual([d for op, d in self.stub.wait_frames(1) if op == tws.wsproto.OP_TEXT], [FRAME.encode()])


    def test_a_message_grant_needs_the_review(self):
        sid = self.wopen(cred="haread")
        self.assert_no_grant_without_review(self.hold(sid, FRAME))


class OtherKinds(AppMixin, bare(tsm.SudoBase)):
    """Kinds the app could always approve keep their level 1 actions and get no review at level 2."""

    def test_http_has_no_review(self):
        code, b = self.api("POST", "/v1/requests", {"mode": "http", "names": ["svc"], "method": "GET",
                                                    "url": "http://127.0.0.1:9/x"})
        rid = json.loads(b)["id"]
        v = self.view(rid)
        self.assertIsNone(v["review"])
        self.assertIsNone(v["hold"])
        self.assertEqual(v["actions"], self.view(rid, 1)["actions"])
        self.assertIn("approve", v["actions"])


if __name__ == "__main__":
    unittest.main()
