"""Auto-approve rules pinned to a script's SHA-256 (`script_sha256` on `env` and `exec` rules).

The properties: the broker, not the client, decides that a script's text is the text the hash names (scripts.hash_verified:
not cut off, and its UTF-8 bytes have the claimed size and hash); an env rule with a pin matches only when EVERY script
file the command runs is verified and pinned; an exec rule with a pin matches only the exact script text the broker will
send, to the rule's interpreter, never a command; a rule without a pin behaves exactly as before; anything else prompts.
Every negative assertion sits beside a positive control in the same test.
"""
import _fast  # noqa: F401  (test-only: prompt server shutdown, fake-clock helpers)
import hashlib
import json
import os
import sys
import unittest

sys.path.insert(0, os.path.dirname(__file__))
sys.path.insert(0, os.path.join(os.path.dirname(__file__), ".."))
import test_e2e as t  # noqa: E402
import test_exec_rules as ter  # noqa: E402
from test_auto_rules import Enrolled  # noqa: E402
from test_exec_intake import _OMIT  # noqa: E402
from secret_broker import autorules, scripts as S, uirules  # noqa: E402

TEXT = "#!/bin/sh\ncurl -s https://api.example.com/status\n"
EDITED = TEXT.replace("status", "statuz")
SHA = hashlib.sha256(TEXT.encode()).hexdigest()
CLIENT = {"id": "c-0a0b0c0d", "name": "box", "legacy": False}


def entry(text=TEXT, path="/srv/job.sh", sha=None, size=None, truncated=False):
    data = text.encode()
    return {"path": path, "size": len(data) if size is None else size,
            "sha256": sha or hashlib.sha256(data).hexdigest(), "text": text, "truncated": truncated}


def env_rule(**kw):
    return {"name": "job", "mode": "env", "secret": "svc", "argv": ["sh", "/srv/job.sh"], "script_sha256": SHA, **kw}


def env_find(rule, argv=("sh", "/srv/job.sh"), scripts=None, cwd=None):
    spec = {"argv": list(argv), "scripts": S.validate(scripts if scripts is not None else [entry()])}
    if cwd:
        spec["cwd"] = cwd
    return autorules.find(autorules.parse([rule]), "env", ["svc"], spec, CLIENT)


class HashVerified(unittest.TestCase):
    def test_only_the_exact_whole_text_is_verified(self):
        self.assertTrue(S.hash_verified(TEXT, SHA, len(TEXT.encode()), False))                     # control
        self.assertTrue(S.hash_verified(TEXT, SHA.upper(), len(TEXT.encode()), False))
        for label, args in {"cut off": (TEXT, SHA, len(TEXT.encode()), True),
                            "the hash of other text": (EDITED, SHA, len(EDITED.encode()), False),
                            "another size": (TEXT, SHA, len(TEXT.encode()) + 1, False),
                            "a lone surrogate": ("a\ud800", hashlib.sha256(b"a").hexdigest(), 1, False),
                            "not text": (None, SHA, 1, False)}.items():
            self.assertFalse(S.hash_verified(*args), label)

    def test_validate_records_it_from_the_raw_text(self):
        good, lying = S.validate([entry(), entry(EDITED, path="/srv/b.sh", sha=SHA)])
        self.assertIs(good["hash_verified"], True)
        self.assertIs(lying["hash_verified"], False)              # the client claimed TEXT's hash for EDITED
        secret = "#!/bin/sh\nexport TOKEN=abcdefghijklmnopqrstuvwxyz0123456789\n"
        scrubbed = S.validate([entry(secret)])[0]
        self.assertNotEqual(scrubbed["text"], secret)              # premise: the stored text was scrubbed...
        self.assertIs(scrubbed["hash_verified"], True)             # ...and the hash was checked on what was sent
        with self.assertRaises(ValueError):                         # a client cannot claim it
            S.validate([{**entry(), "hash_verified": True}])


class EnvParse(unittest.TestCase):
    def test_one_or_several_hashes_and_bad_values_name_the_field(self):
        self.assertEqual(autorules.parse([env_rule()])[0]["script_sha256"], frozenset({SHA}))
        self.assertEqual(autorules.parse([env_rule(script_sha256=[SHA.upper(), "b" * 64])])[0]["script_sha256"],
                         frozenset({SHA, "b" * 64}))
        self.assertIsNone(autorules.parse([env_rule(script_sha256=None)])[0]["script_sha256"])
        for bad in ("abc", "g" * 64, [], ["a" * 64] * 11, 5, ["a" * 64, 1]):
            with self.assertRaises(ValueError) as cm:
                autorules.parse([env_rule(script_sha256=bad)])
            self.assertIn("auto_approve[0].script_sha256", str(cm.exception))

    def test_stored_round_trip_and_the_table_text(self):
        raw = {"id": "e0001", "name": "job", "mode": "env", "argv": ["sh", "/srv/job.sh"], "script_sha256": SHA,
               "by": "alice", "at": "2026-12-01T00:00:00Z", "expires_at": None}
        rules = autorules.parse_stored([raw], "svc")
        self.assertEqual(autorules.serialize_stored(rules), [raw])
        self.assertEqual(uirules.describe(rules[0]), f"run: sh /srv/job.sh, with script sha256 {SHA}")
        plain = autorules.parse_stored([{k: v for k, v in raw.items() if k != "script_sha256"}], "svc")
        self.assertNotIn("script_sha256", autorules.serialize_stored(plain)[0])
        self.assertEqual(uirules.describe(plain[0]), "run: sh /srv/job.sh")


class EnvMatch(unittest.TestCase):
    def test_the_pinned_text_matches_and_anything_else_does_not(self):
        self.assertIsNotNone(env_find(env_rule()))                                           # control
        self.assertIsNotNone(env_find(env_rule(script_sha256=["b" * 64, SHA])))              # one of several
        refused = {
            "edited script": [entry(EDITED)],
            "client lies about the hash": [entry(EDITED, sha=SHA)],
            "cut off": [entry(truncated=True)],
            "wrong size": [entry(size=3)],
            "a second entry for the same path with other text": [entry(), entry(EDITED)],
            "no entry for the script": [entry(path="/srv/other.sh")],
            "no scripts at all": [],
        }
        for label, scripts in refused.items():
            self.assertIsNone(env_find(env_rule(), scripts=scripts), label)

    def test_a_command_that_runs_no_script_file_never_matches_a_pin(self):
        for argv in (["echo", "hi"], ["sh", "-c", "echo hi"]):
            self.assertIsNotNone(env_find(env_rule(argv=argv, script_sha256=None), argv=argv, scripts=[]), argv)
            self.assertIsNone(env_find(env_rule(argv=argv), argv=argv, scripts=[entry()]), argv)

    def test_every_script_the_command_runs_must_be_pinned(self):
        argv = ["sh", "-c", "sh /srv/job.sh && sh /srv/two.sh"]
        two = entry(EDITED, path="/srv/two.sh")
        both = env_rule(argv=argv, script_sha256=[SHA, two["sha256"]])
        self.assertIsNotNone(env_find(both, argv=argv, scripts=[entry(), two]))             # control
        self.assertIsNone(env_find(env_rule(argv=argv), argv=argv, scripts=[entry(), two]))  # only one is pinned

    def test_a_relative_operand_is_matched_the_way_visibility_matches_it(self):
        argv = ["sh", "job.sh"]
        self.assertIsNotNone(env_find(env_rule(argv=argv), argv=argv, cwd="/srv"))
        self.assertIsNone(env_find(env_rule(argv=argv), argv=argv, cwd="/elsewhere"))

    def test_pinned_by_alone_refuses_stdin_and_an_operand_without_text(self):
        # script_not_visible refuses these first in a real request; pinned_by must refuse them on its own too
        ok = S.validate([entry()])
        self.assertTrue(S.pinned_by(["sh", "/srv/job.sh"], ok, None, {SHA}))                 # control
        self.assertFalse(S.pinned_by(["sh", "/srv/job.sh"], [], None, {SHA}))
        self.assertFalse(S.pinned_by(["sh", "-"], S.validate([entry(path="-")]), None, {SHA}))
        self.assertFalse(S.pinned_by(["echo", "hi"], ok, None, {SHA}))

    def test_without_a_pin_nothing_changes(self):
        rule = env_rule(script_sha256=None)
        self.assertIsNotNone(env_find(rule, scripts=[entry(EDITED)]))      # the old rule: argv and visibility only


class ExecParse(unittest.TestCase):
    def rule(self, **kw):
        base = {"name": "check", "mode": "exec", "secret": "deploy", "host": ter.H, "account": ter.A,
                "script_sha256": SHA}
        base.update(kw)
        return {k: v for k, v in base.items() if v is not None}

    def test_a_script_rule_takes_a_hash_and_an_interpreter(self):
        r = autorules.parse([self.rule()])[0]
        self.assertEqual((r["script_sha256"], r["interpreter"], r["argv"]), (frozenset({SHA}), "sh", None))
        self.assertEqual(autorules.parse([self.rule(interpreter="bash")])[0]["interpreter"], "bash")
        cmd = autorules.parse([ter.cfg_rule()])[0]
        self.assertEqual((cmd["script_sha256"], cmd["interpreter"]), (None, None))          # command rules unchanged

    def test_mistakes_name_the_field(self):
        for label, raw, field in (
                ("both", self.rule(argv=["systemctl"]), "auto_approve[0] needs exactly one of argv"),
                ("neither", self.rule(script_sha256=None), "auto_approve[0] needs exactly one of argv"),
                ("bad interpreter", self.rule(interpreter="python3"), "auto_approve[0].interpreter"),
                ("interpreter without a hash", ter.cfg_rule(interpreter="sh"), "auto_approve[0].interpreter"),
                ("bad hash", self.rule(script_sha256="x"), "auto_approve[0].script_sha256")):
            with self.assertRaises(ValueError, msg=label) as cm:
                autorules.parse([raw])
            self.assertIn(field, str(cm.exception), label)

    def test_stored_round_trip_and_the_table_text(self):
        raw = {"id": "x0002", "name": "check", "mode": "exec", "host": ter.H, "account": ter.A, "port": 22,
               "script_sha256": SHA, "interpreter": "bash", "by": "alice", "at": ter.AT, "expires_at": None}
        rules = autorules.parse_stored([raw], "deploy", ssh=True)
        self.assertEqual(autorules.serialize_stored(rules), [raw])
        self.assertEqual(uirules.describe(rules[0]),
                         f"run on {ter.H}:22 as {ter.A}: a bash script, with sha256 {SHA}")
        sh = {k: v for k, v in raw.items() if k != "interpreter"}
        self.assertEqual(autorules.serialize_stored(autorules.parse_stored([sh], "deploy", ssh=True)), [sh])


class ExecMatch(unittest.TestCase):
    def rules(self, **kw):
        return autorules.parse([{"name": "check", "mode": "exec", "secret": "deploy", "host": ter.H,
                                 "account": ter.A, "script_sha256": SHA, **kw}])

    def test_only_the_exact_script_for_the_rules_interpreter_matches(self):
        sc = {"text": TEXT, "interpreter": "sh"}
        self.assertIsNotNone(ter.find(self.rules(), ter.spec(script=sc)))                     # control
        self.assertIsNotNone(ter.find(self.rules(interpreter="bash"), ter.spec(script={**sc, "interpreter": "bash"})))
        refused = {
            "edited": ter.spec(script={"text": EDITED, "interpreter": "sh"}),
            "trailing newline": ter.spec(script={"text": TEXT + "\n", "interpreter": "sh"}),
            "other interpreter": ter.spec(script={"text": TEXT, "interpreter": "bash"}),
            "a command": ter.spec(TEXT.strip()),
            "other host": ter.spec(script=sc, host="other.example.com"),
            "other account": ter.spec(script=sc, user="root"),
            "other port": ter.spec(script=sc, port=2222),
        }
        for label, s in refused.items():
            self.assertIsNone(ter.find(self.rules(), s), label)

    def test_a_spec_with_a_command_beside_the_script_never_matches(self):
        # the intake refuses both at once; the matcher must not rely on that
        s = ter.spec(script={"text": TEXT, "interpreter": "sh"})
        self.assertIsNotNone(ter.find(self.rules(), s))                                         # control
        self.assertIsNone(ter.find(self.rules(), {**s, "command": "rm -rf /srv"}))

    def test_a_command_rule_still_never_matches_a_script(self):
        rules = autorules.parse([ter.cfg_rule()])
        self.assertIsNotNone(ter.find(rules, ter.spec()))
        self.assertIsNone(ter.find(rules, ter.spec(script={"text": "systemctl status nginx", "interpreter": "sh"})))


class EnvPinnedEndToEnd(Enrolled, t.Harness):
    def setUp(self):
        super().setUp()
        self.broker.auto_rules = autorules.parse([{"name": "job", "mode": "env", "secret": "svc",
                                                   "argv": ["sh", "/srv/job.sh"], "script_sha256": SHA}])

    def env(self, text):
        code, body = self.api("POST", "/v1/requests", {"mode": "env", "names": ["svc"], "argv": ["sh", "/srv/job.sh"],
                                                       "scripts": [entry(text)]})
        self.assertEqual(code, 202, body)
        return json.loads(body)["id"]

    def test_the_pinned_script_runs_without_a_prompt_and_an_edited_one_asks(self):
        rid = self.env(TEXT)
        _, b = self.api("GET", f"/v1/requests/{rid}?wait=3")
        self.assertEqual(json.loads(b)["env"], {"SVC_TOKEN": t.SECRET})
        self.assertEqual(self.notifier.sent, [])
        self.assertEqual(self.events("auto_rule_used")[-1]["rule_name"], "job")
        self.env(EDITED)
        self.assertEqual(len(self.notifier.sent), 1)                     # a human is asked for the edited script
        self.assertEqual(len(self.events("auto_rule_used")), 1)


class ExecPinnedEndToEnd(ter.RulesBase):
    def setUp(self):
        super().setUp()
        self.broker.auto_rules = autorules.parse([{"name": "check", "mode": "exec", "secret": "deploy", "host": ter.H,
                                                   "account": ter.A, "script_sha256": SHA,
                                                   "clients": [self.agent.id]}])

    def test_the_pinned_script_runs_without_a_prompt_and_an_edited_one_asks(self):
        req = self.ask_done(command=_OMIT, script={"text": TEXT})
        self.assertEqual(self.ran, [req.id])
        self.assertEqual(self.events("auto_rule_used")[-1]["rule_name"], "check")
        self.assertEqual(self.events("approved")[-1]["decision_source"], "config_rule")
        for body in ({"command": _OMIT, "script": {"text": EDITED}},
                     {"command": _OMIT, "script": {"text": TEXT, "interpreter": "bash"}}):
            for r in self.broker._by_id.values():
                r.status = "expired"
            self.assertEqual(self.ask_done(wait=False, **body).status, "pending", body)
        self.assertEqual(len(self.ran), 1)

    def test_the_ssh_key_form_stores_a_script_rule(self):
        self.broker.auto_rules = []
        fields = {"name": "pinned", "mode": "exec", "host": ter.H, "account": ter.A, "argv": [],
                  "script_sha256": SHA.upper(), "interpreter": "sh", "client": self.agent.id}
        res = self.broker.add_auto_rule("deploy", fields, "never", True, "alice")
        self.assertEqual(res["status"], "created", res)
        [rule] = self.broker.auto_rules_of("deploy")
        self.assertEqual((rule["script_sha256"], rule["argv"]), (frozenset({SHA}), None))
        self.assertEqual(self.ask_done(command=_OMIT, script={"text": TEXT}).status, "approved")
        both = dict(fields, name="both", argv=["systemctl", "status"])
        refused = self.broker.add_auto_rule("deploy", both, "never", True, "alice")
        self.assertEqual(refused["status"], "refused")
        self.assertEqual(len(self.broker.auto_rules_of("deploy")), 1)


if __name__ == "__main__":
    unittest.main()
