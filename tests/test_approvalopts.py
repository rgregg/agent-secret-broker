"""Approval options (docs/proposals/approval-options.md): the pure matching rules in approvalopts.py, and the grant
store's conversion of files written before them (never wider than they were)."""
import _fast  # noqa: F401  (test-only: prompt server shutdown, fake-clock helpers)
import hashlib
import json
import os
import sys
import tempfile
import time
import unittest

sys.path.insert(0, os.path.join(os.path.dirname(__file__), ".."))
from secret_broker import approvalopts as ao  # noqa: E402
from secret_broker import grants as grants_mod  # noqa: E402

FP = "SHA256:" + "a" * 43
OTHER_FP = "SHA256:" + "b" * 43
T = (FP, "ryan")


def http(method="GET", url="https://api.example/x", headers=None, body=None):
    sp = {"method": method, "url": url, "headers": headers if headers is not None else {"A": "Bearer {{T}}"}}
    if body is not None:
        sp["body"] = body
    return sp


def script(text):
    return {"path": "run.sh", "text": text, "sha256": hashlib.sha256(text.encode()).hexdigest()}


def env(argv=("bash", "run.sh"), scripts=None, cwd="/w"):
    sp = {"argv": list(argv), "cwd": cwd}
    if scripts is not None:
        sp["scripts"] = scripts
    return sp


def v(mode, spec, names=("svc",), level="low", target=None, hidden=False, client="c-1"):
    return ao.view(mode, spec, names, client, level, target, hidden)


def grant(kind, mode, names=("svc",), **kw):
    g = {"id": "g", "kind": kind, "mode": mode, "secrets": sorted(names), "client": "c-1", "origin": kw.pop("origin",
                                                                                                         mode)}
    g.update(kw)
    return g


def exact_from(mode, spec, target=None, **kw):
    return grant("exact", ao.family(mode, spec), match=ao.fingerprint(mode, spec, target),
                 **({"target": list(target)} if target else {}), **kw)


class Fingerprint(unittest.TestCase):
    def test_stable_and_order_free_where_order_means_nothing(self):
        a = ao.fingerprint("http", http(headers={"A": "1", "B": "2"}))
        b = ao.fingerprint("http", http(headers={"b": "2", "a": "1"}))
        self.assertEqual(a, b)                                   # header names are case-insensitive, unordered
        self.assertTrue(a.startswith("sha256:"))

    def test_every_part_of_an_http_request_counts(self):
        base = ao.fingerprint("http", http())
        for other in (http(method="POST"), http(url="https://api.example/y"), http(headers={"A": "Bearer {{U}}"}),
                      http(body="x"), http(url="https://api.example/x?q=1")):
            self.assertNotEqual(ao.fingerprint("http", other), base, other)

    def test_env_uses_argv_cwd_and_verified_hashes(self):
        a = ao.fingerprint("env", env(scripts=[script("echo 1")]))
        self.assertNotEqual(a, ao.fingerprint("env", env(scripts=[script("echo 2")])))   # the script changed
        self.assertNotEqual(a, ao.fingerprint("env", env(cwd="/x", scripts=[script("echo 1")])))
        self.assertNotEqual(a, ao.fingerprint("env", env(argv=("bash", "run.sh", "-v"), scripts=[script("echo 1")])))

    def test_env_with_code_from_stdin_or_an_unverified_hash_has_none(self):
        self.assertIsNone(ao.fingerprint("env", env(scripts=[{"stdin": True}])))
        self.assertIsNone(ao.fingerprint("env", env(argv=("bash", "-"))))
        lie = {"path": "run.sh", "text": "echo 1", "sha256": "0" * 64}                    # a hash the client claimed
        self.assertIsNone(ao.fingerprint("env", env(scripts=[lie])))
        cut = {**script("echo 1"), "truncated": True}
        self.assertIsNone(ao.fingerprint("env", env(scripts=[cut])))

    def test_exec_needs_a_target_and_binds_command_or_script(self):
        self.assertIsNone(ao.fingerprint("exec", {"command": "uptime"}))
        a = ao.fingerprint("exec", {"command": "uptime"}, T)
        self.assertNotEqual(a, ao.fingerprint("exec", {"command": "uptime"}, (OTHER_FP, "ryan")))
        self.assertNotEqual(a, ao.fingerprint("exec", {"command": "uptime"}, (FP, "root")))
        self.assertNotEqual(a, ao.fingerprint("exec", {"command": "df"}, T))
        s1 = ao.fingerprint("exec", {"script": {"text": "a", "interpreter": "bash"}}, T)
        self.assertNotEqual(s1, ao.fingerprint("exec", {"script": {"text": "b", "interpreter": "bash"}}, T))
        self.assertNotEqual(s1, ao.fingerprint("exec", {"script": {"text": "a", "interpreter": "sh"}}, T))

    def test_no_fingerprint_for_modes_no_grant_covers(self):
        self.assertIsNone(ao.fingerprint("store", {}))
        self.assertIsNone(ao.fingerprint("http", {**http(), "store_as": "x"}))
        self.assertIsNone(ao.family("sudo", {}))
        self.assertIsNone(ao.family("plan", {}))


class ReviewFindings(unittest.TestCase):
    def test_env_script_with_crlf_and_a_scrubbed_token_keeps_its_exact_option(self):
        # S1: the hash is checked against the text as sent; the stored text is cleaned and scrubbed for display
        from secret_broker import scripts as scripts_mod
        raw = "echo start\r\nexport token=abcd1234efgh5678ijkl9012mnop3456\r\nAKIAABCDEFGHIJKLMNOP\r\n"
        sent = [{"path": "run.sh", "text": raw, "size": len(raw.encode()),
                 "sha256": hashlib.sha256(raw.encode()).hexdigest(), "truncated": False}]
        checked = scripts_mod.validate(sent)
        self.assertNotEqual(checked[0]["text"], raw)                           # (premise) it was cleaned
        self.assertTrue(checked[0]["hash_verified"])
        spec = env(scripts=checked)
        self.assertIsNotNone(ao.fingerprint("env", spec))
        self.assertEqual(ao.covers(exact_from("env", spec), v("env", spec)), (True, None))
        unverified = env(scripts=[{**checked[0], "hash_verified": False}])
        self.assertIsNone(ao.fingerprint("env", unverified))

    def test_a_held_websocket_message_matches_on_another_open_session(self):
        # S4: design 3.2, the session is not part of "this exact message"
        m1 = {"session": "s-one", "type": "call_service", "sha256": "ab" * 32}
        m2 = {**m1, "session": "s-two"}
        self.assertEqual(ao.fingerprint("ws_message", m1), ao.fingerprint("ws_message", m2))
        self.assertEqual(ao.covers(exact_from("ws_message", m1), v("ws_message", m2)), (True, None))
        self.assertNotEqual(ao.fingerprint("ws_message", m1), ao.fingerprint("ws_message", {**m1, "sha256": "cd" * 32}))

    def test_an_any_grant_made_on_an_ssh_key_never_covers_other_families(self):
        # S6: fail closed in covers itself, whatever intake does
        for g in (grant("any", "*", origin="exec", target=list(T)), grant("any", "*", origin="ssh_sign")):
            for mode, spec in (("http", http()), ("env", env()), ("ws_message", {"session": "s"}),
                               ("session", {"hosts": ["x"], "methods": ["GET"], "ttl_s": 60, "max_calls": 1})):
                self.assertEqual(ao.covers(g, v(mode, spec)), (False, "mode"), (g["origin"], mode))


class Exact(unittest.TestCase):
    def test_covers_only_the_same_request(self):
        g = exact_from("http", http())
        self.assertEqual(ao.covers(g, v("http", http())), (True, None))
        self.assertEqual(ao.covers(g, v("http", http(method="DELETE"))), (False, "fingerprint"))
        self.assertEqual(ao.covers(g, v("http", http(), level="high")), (True, None))   # the risk is not re-judged

    def test_never_another_set_or_mode(self):
        g = exact_from("http", http())
        self.assertEqual(ao.covers(g, v("http", http(), names=("svc", "other"))), (False, "names"))
        self.assertEqual(ao.covers(g, v("env", env())), (False, "mode"))

    def test_env_from_stdin_is_never_covered(self):
        g = exact_from("env", env(scripts=[script("x")]))
        self.assertEqual(ao.covers(g, v("env", env(scripts=[{"stdin": True}]), hidden=True)),
                         (False, "script_not_visible"))

    def test_exec_is_pinned_to_its_server(self):
        g = exact_from("exec", {"command": "uptime"}, T)
        self.assertEqual(ao.covers(g, v("exec", {"command": "uptime"}, target=T)), (True, None))
        self.assertEqual(ao.covers(g, v("exec", {"command": "uptime"}, target=(OTHER_FP, "ryan"))), (False, "target"))

    def test_session_bounds(self):
        spec = {"hosts": ["api.example"], "methods": ["GET", "POST"], "ttl_s": 600, "max_calls": 50}
        rule = ao.bounds("session", spec)
        self.assertIsNotNone(rule)
        stored = ao.bounds_json(rule)
        json.dumps(stored)                                                       # it persists as JSON
        g = grant("exact", "http_session", bounds=stored)
        self.assertEqual(ao.covers(g, v("session", spec)), (True, None))
        narrower = {**spec, "methods": ["GET"], "ttl_s": 300}
        self.assertEqual(ao.covers(g, v("session", narrower)), (True, None))
        for wider in ({**spec, "methods": ["GET", "DELETE"]}, {**spec, "hosts": ["evil.example"]}):
            self.assertEqual(ao.covers(g, v("session", wider)), (False, "bounds"), wider)
        longer = {**spec, "ttl_s": 1200, "max_calls": 500}                        # covered, cut to the approved limits
        self.assertEqual(ao.grant_limits(g, v("session", longer)), (600, 50))
        self.assertEqual(ao.covers(grant("exact", "http_session", bounds={"mode": "x"}), v("session", spec)),
                         (False, "bounds"))

    def test_a_websocket_session_grant_is_for_its_exact_path_and_query(self):
        base = {"kind": "ws", "scheme": "wss", "host": "ha.example", "port": 443, "hosts": ["ha.example:443"],
                "target": "/api/websocket", "ttl_s": 600, "max_calls": 100}
        rule = ao.bounds("session", base)
        stored = ao.bounds_json(rule)
        self.assertEqual(stored["exact_target"], "/api/websocket")
        g = grant("exact", "ws_session", bounds=json.loads(json.dumps(stored)))
        self.assertEqual(ao.covers(g, v("session", base)), (True, None))
        for target in ("/api/websocket/other", "/api/websocket?token=x", "/api"):
            self.assertEqual(ao.covers(g, v("session", {**base, "target": target})), (False, "bounds"), target)
        q = {**base, "target": "/api/websocket?a=1"}
        gq = grant("exact", "ws_session", bounds=ao.bounds_json(ao.bounds("session", q)))
        self.assertEqual(ao.covers(gq, v("session", q)), (True, None))
        self.assertEqual(ao.covers(gq, v("session", {**q, "target": "/api/websocket?a=2"})), (False, "bounds"))
        no_target = {k: x for k, x in stored.items() if k != "exact_target"}
        with self.assertRaises(ValueError):
            ao.bounds_rule(no_target)                       # a stored WebSocket grant without its target is refused


class Ceiling(unittest.TestCase):
    def test_same_family_up_to_its_rating(self):
        g = grant("ceiling", "http", max_risk="medium")
        self.assertEqual(ao.covers(g, v("http", http(method="DELETE", url="https://other/"), level="low")),
                         (True, None))
        self.assertEqual(ao.covers(g, v("http", http(), level="medium")), (True, None))
        self.assertEqual(ao.covers(g, v("http", http(), level="high")), (False, "risk"))
        self.assertEqual(ao.covers(g, v("http", http(), level=None)), (False, "risk"))     # no rating is high
        self.assertEqual(ao.covers(g, v("env", env(), level="low")), (False, "mode"))

    def test_never_a_hidden_script(self):
        g = grant("ceiling", "env", max_risk="high")
        self.assertEqual(ao.covers(g, v("env", env(), hidden=True)), (False, "script_not_visible"))

    def test_exec_needs_the_same_server(self):
        g = grant("ceiling", "exec", max_risk="medium", target=list(T))
        self.assertEqual(ao.covers(g, v("exec", {"command": "df"}, target=T)), (True, None))
        self.assertEqual(ao.covers(g, v("exec", {"command": "df"}, target=None)), (False, "target"))
        self.assertEqual(ao.covers(g, v("exec", {"command": "df"}, target=(FP, "root"))), (False, "target"))


class Any(unittest.TestCase):
    def test_crosses_families_for_the_same_set(self):
        g = grant("any", "*", origin="http")
        for mode, spec in (("http", http(method="DELETE")), ("env", env()), ("ws_message", {"session": "s"}),
                           ("session", {"hosts": ["x"], "methods": ["GET"], "ttl_s": 60, "max_calls": 1})):
            self.assertEqual(ao.covers(g, v(mode, spec, level="high")), (True, None), mode)
        self.assertEqual(ao.covers(g, v("env", env(), hidden=True)), (True, None))       # said on the card
        self.assertEqual(ao.covers(g, v("http", http(), names=("svc", "x"))), (False, "names"))
        self.assertEqual(ao.covers(g, v("store", {})), (False, "mode"))

    def test_on_a_server_it_stays_on_that_server(self):
        g = grant("any", "*", origin="exec", target=list(T))
        self.assertEqual(ao.covers(g, v("exec", {"command": "rm -rf /x"}, level="high", target=T)), (True, None))
        self.assertEqual(ao.covers(g, v("ssh_sign", {}, target=T)), (True, None))
        self.assertEqual(ao.covers(g, v("exec", {"command": "x"}, target=(OTHER_FP, "ryan"))), (False, "target"))
        self.assertEqual(ao.covers(g, v("ssh_sign", {}, target=None)), (False, "target"))

    def test_an_ssh_login_with_no_verified_server_covers_ssh_signing_only(self):
        g = grant("any", "*", origin="ssh_sign")
        self.assertEqual(ao.covers(g, v("ssh_sign", {}, target=None)), (True, None))
        self.assertEqual(ao.covers(g, v("ssh_sign", {}, target=T)), (True, None))
        self.assertEqual(ao.covers(g, v("exec", {"command": "x"}, target=T)), (False, "target"))

    def test_converted_grants_keep_their_one_mode_and_methods(self):
        reads = grant("any", "http", methods=["GET", "HEAD", "OPTIONS"])
        self.assertEqual(ao.covers(reads, v("http", http())), (True, None))
        self.assertEqual(ao.covers(reads, v("http", http(method="POST"))), (False, "method"))
        self.assertEqual(ao.covers(reads, v("env", env())), (False, "mode"))
        legacy = grant("any", "legacy")
        self.assertEqual(ao.covers(legacy, v("http", http(method="POST"))), (True, None))
        self.assertEqual(ao.covers(legacy, v("ssh_sign", {})), (True, None))
        self.assertEqual(ao.covers(legacy, v("env", env())), (False, "mode"))
        old_env = grant("any", "env")                       # an env grant saved before approval options
        self.assertEqual(ao.covers(old_env, v("env", env())), (True, None))
        self.assertEqual(ao.covers(old_env, v("env", env(), hidden=True)), (False, "script_not_visible"))


class Words(unittest.TestCase):
    def test_labels_never_name_the_credential(self):
        self.assertEqual(ao.covers_label("exact", "http", ["svc"]), "this exact request again")    # older grants
        self.assertEqual(ao.covers_label("ceiling", "http", ["svc"], level="medium"),
                         "web calls with this credential rated medium or lower")
        self.assertTrue(ao.covers_label("risk", "http", ["svc"], level="medium")
                        .startswith("anything with this credential rated medium or lower: web calls, run-with-secret"))
        self.assertEqual(ao.covers_label("risk", "exec", ["a", "b"], level=None, where="ryan@nas", is_ssh_key=True,
                                         target=T),
                         "anything with these credentials on ryan@nas rated high or lower: remote commands, SSH logins")
        self.assertIn("everything with this credential, whatever its risk rating: web calls, run-with-secret",
                      ao.covers_label("any", "http", ["s"]))
        self.assertEqual(ao.covers_label("any", "exec", ["k"], where="ryan@nas", is_ssh_key=True, target=T),
                         "everything with this credential on ryan@nas, whatever its risk rating: remote commands, "
                         "SSH logins")
        self.assertEqual(ao.covers_label("any", "ssh_sign", ["k"], is_ssh_key=True),
                         "everything with this credential, whatever its risk rating: SSH logins")

    def test_option_4_confirmation(self):
        self.assertIsNone(ao.confirm_text("exact", "x", 15))
        t = ao.confirm_text("any", "anything with this credential", 15)
        self.assertIn("for 15 minutes?", t)
        self.assertIn("whatever its risk rating", t)
        self.assertNotIn("cannot read", t)
        self.assertIn("cannot read", ao.confirm_text("any", "x", "the chosen time", hidden_scripts=True))

    def test_where_label_prefers_a_known_name(self):
        self.assertEqual(ao.where_label(T, {FP: ["nas.lan"]}), "ryan@nas.lan")
        self.assertTrue(ao.where_label(T).startswith("ryan@SHA256:"))
        self.assertIsNone(ao.where_label(None))


class StoreConversion(unittest.TestCase):
    """Files written before format 6 load converted, never wider; a format-6 file is invisible to older brokers."""

    def setUp(self):
        self.dir = tempfile.mkdtemp()
        self.path = os.path.join(self.dir, "grants.json")
        self.logged = []
        self.now = time.time()

    def store(self, resolve=None):
        s = grants_mod.GrantStore(self.path, lambda n, **k: self.logged.append((n, k)), resolve_exec=resolve)
        s.load()
        return s

    def write(self, data):
        with open(self.path, "w") as f:
            json.dump(data, f)

    def old(self, **kw):
        return {"id": "g1", "secrets": ["svc"], "scope": "any", "minutes": 15, "created_at": self.now,
                "expires_at": self.now + 600, "created_by": "alice", **kw}

    def test_each_old_shape(self):
        self.write({"version": 5, "grants": [self.old(id="a1", scope="read", mode="http")],
                    "client_grants": [self.old(id="a2", mode="env", client="c-0a1b2c3d"),
                                      self.old(id="a3", secrets=["k"])],
                    "exec_grants": [self.old(id="a4", secrets=["k"], mode="exec", client="c-0a1b2c3d",
                                             target=["nas", 22, "ryan"], max_risk="medium")]})
        got = {g["id"]: g for g in self.store(resolve=lambda names, h, p, a: FP if h == "nas" else None).active()}
        self.assertEqual((got["a1"]["kind"], got["a1"]["mode"], got["a1"]["methods"], got["a1"]["client"]),
                         ("any", "http", ["GET", "HEAD", "OPTIONS"], "*"))
        self.assertEqual((got["a2"]["kind"], got["a2"]["mode"], got["a2"]["client"]), ("any", "env", "c-0a1b2c3d"))
        self.assertEqual((got["a3"]["kind"], got["a3"]["mode"]), ("any", "legacy"))
        self.assertEqual((got["a4"]["kind"], got["a4"]["mode"], got["a4"]["target"], got["a4"]["max_risk"]),
                         ("ceiling", "exec", [FP, "ryan"], "medium"))
        with open(self.path) as f:
            data = json.load(f)
        self.assertEqual(sorted(data), ["approval_grants", "version"])        # rewritten once, in the new key
        self.assertEqual(data["version"], 6)

    def test_an_exec_grant_whose_host_is_not_pinned_now_is_dropped(self):
        self.write({"version": 5, "exec_grants": [self.old(mode="exec", target=["nas", 22, "ryan"], max_risk="low")]})
        self.assertEqual(self.store(resolve=lambda *a: None).active(), [])
        self.assertIn("grant_dropped", [n for n, _ in self.logged])

    def test_round_trip_of_every_kind(self):
        s = self.store()
        rule = ao.bounds("session", {"hosts": ["api.example"], "methods": ["GET"], "ttl_s": 600, "max_calls": 5})
        s.add(["svc"], 15, "exact", "http", "a", "dashboard", "r", match="sha256:" + "0" * 64)
        s.add(["svc"], 15, "exact", "http_session", "a", "dashboard", "r", bounds=ao.bounds_json(rule))
        s.add(["svc"], 15, "ceiling", "exec", "a", "dashboard", "r", target=T, max_risk="medium", client="c-0a1b2c3d")
        s.add(["svc"], 15, "any", "*", "a", "dashboard", "r", origin="env", client="c-0a1b2c3d")
        back = self.store().active()
        self.assertEqual(sorted((g["kind"], g["mode"]) for g in back),
                         [("any", "*"), ("ceiling", "exec"), ("exact", "http"), ("exact", "http_session")])
        sess = next(g for g in back if g["mode"] == "http_session")
        self.assertEqual(ao.bounds_rule(sess["bounds"])["methods"], frozenset({"GET"}))

    def test_two_exact_session_grants_on_different_bounds_both_stay(self):
        # S5: the store key includes the bounds of an exact session grant
        s = self.store()
        for host in ("api-a.example", "api-b.example"):
            rule = ao.bounds("session", {"hosts": [host], "methods": ["GET"], "ttl_s": 600, "max_calls": 5})
            s.add(["svc"], 15, "exact", "http_session", "a", "dashboard", "r", bounds=ao.bounds_json(rule),
                  client="c-0a1b2c3d")
        self.assertEqual(len(s.active()), 2)
        self.assertEqual(len(self.store().active()), 2)                       # and both persist

    def test_malformed_new_entries_are_skipped(self):
        good = {"id": "n1", "secrets": ["svc"], "kind": "ceiling", "mode": "http", "client": "*", "minutes": 15,
                "created_at": self.now, "expires_at": self.now + 600, "created_by": "a", "max_risk": "low"}
        for bad in ({"kind": "everything"}, {"mode": "sudo"}, {"max_risk": "none"}, {"kind": "exact"},
                    {"kind": "exact", "match": "md5:x"}, {"mode": "exec"}, {"target": ["only-one"]},
                    {"methods": ["DELETE"]}, {"kind": "exact", "mode": "http_session", "bounds": {"mode": "x"}}):
            self.write({"version": 6, "approval_grants": [{**good, **bad}]})
            self.logged.clear()
            self.assertEqual(self.store().active(), [], bad)
            self.assertIn("grants_file_corrupt", [n for n, _ in self.logged], bad)
        self.write({"version": 6, "approval_grants": [good]})
        self.assertEqual(len(self.store().active()), 1)

    def test_add_validates(self):
        s = self.store()
        for args, kw in ((("nope", "http"), {}), (("any", "sudo"), {}), (("exact", "http"), {}),
                         (("ceiling", "http"), {}), (("ceiling", "exec"), {"max_risk": "low"})):
            with self.assertRaises(ValueError, msg=(args, kw)):
                s.add(["svc"], 5, *args, "a", "dashboard", "r", **kw)

    def test_caps(self):
        s = self.store()
        for i in range(grants_mod.MAX_PER_SET):
            self.assertIsInstance(s.add(["svc"], 5, "exact", "http", "a", "d", "r", match=f"sha256:{i}"), dict)
        self.assertEqual(s.add(["svc"], 5, "exact", "http", "a", "d", "r", match="sha256:x"), "cap")
        # the same key again replaces (and restarts) instead of counting
        self.assertIsInstance(s.add(["svc"], 5, "exact", "http", "a", "d", "r", match="sha256:0"), dict)

    def test_candidates_narrowest_first_and_own_client_first(self):
        s = self.store()
        s.add(["svc"], 5, "any", "*", "a", "d", "r", client="c-0a1b2c3d", origin="http")
        s.add(["svc"], 5, "ceiling", "http", "a", "d", "r", client="c-0a1b2c3d", max_risk="low")
        s.add(["svc"], 5, "exact", "http", "a", "d", "r", match="sha256:1")              # any client
        s.add(["svc"], 5, "exact", "http", "a", "d", "r", match="sha256:2", client="c-0a1b2c3d")
        s.add(["svc"], 5, "any", "*", "a", "d", "r", client="c-ffffffff", origin="http")  # another client's
        got = [(g["kind"], g["client"]) for g in s.candidates(["svc"], "c-0a1b2c3d")]
        self.assertEqual(got, [("exact", "c-0a1b2c3d"), ("exact", "*"), ("ceiling", "c-0a1b2c3d"),
                               ("any", "c-0a1b2c3d")])
        self.assertEqual([g["client"] for g in s.candidates(["svc"], None)], ["*"])

    def test_hour_cap(self):
        s = self.store()
        self.assertEqual(s.add(["svc"], 1440, "exact", "http", "a", "d", "r", match="sha256:1")["minutes"], 60)


if __name__ == "__main__":
    unittest.main()
