"""Reachability before asking (docs/proposals/approval-options.md, section 9): an exec request whose server cannot be
reached, or whose account would refuse the key, is answered directly with `unreachable` and nobody is asked, not
even to deny. The auth pre-check asks the server through an agent that lists the key and refuses every signature."""
import _fast  # noqa: F401  (test-only: prompt server shutdown, fake-clock helpers)
import json
import os
import shutil
import stat
import sys
import tempfile
import unittest
from unittest import mock

sys.path.insert(0, os.path.dirname(__file__))
sys.path.insert(0, os.path.join(os.path.dirname(__file__), ".."))
import test_exec_intake as ti  # noqa: E402
from test_exec_unpinned import NEW  # noqa: E402
from secret_broker import audit_api, execmode, execprecheck, execrun, sshkey  # noqa: E402

FAKE_SSH = r'''#!{python}
"""A stand-in ssh for the pre-check: speaks the agent protocol to SSH_AUTH_SOCK like OpenSSH does."""
import json, os, socket, struct, sys, time
here = os.path.dirname(os.path.abspath(__file__))
cfg = json.load(open(os.path.join(here, "mode.json")))
rec = {{"argv": sys.argv[1:], "env": sorted(os.environ)}}
def ex(c, m):
    c.sendall(struct.pack(">I", len(m)) + m)
    n = struct.unpack(">I", c.recv(4))[0]
    b = b""
    while len(b) < n:
        b += c.recv(n - len(b))
    return b
if cfg["mode"] == "sleep":
    time.sleep(30)
if cfg["mode"] in ("pk_ok", "pk_rejected"):
    c = socket.socket(socket.AF_UNIX)
    c.connect(os.environ["SSH_AUTH_SOCK"])
    ids = ex(c, bytes([11]))
    rec["ids"] = ids.hex()
    if cfg["mode"] == "pk_ok":                 # the server said PK_OK: ssh asks the agent to sign
        n = struct.unpack(">I", ids[5:9])[0]
        blob = ids[9:9 + n]
        rec["sign_reply"] = ex(c, bytes([13]) + struct.pack(">I", len(blob)) + blob
                               + struct.pack(">I", 8) + b"sessdata" + struct.pack(">I", 0)).hex()
    rec["other_reply"] = ex(c, bytes([27]) + struct.pack(">I", 24) + b"session-bind@openssh.com").hex()
open(os.path.join(here, "rec.json"), "w").write(json.dumps(rec))
sys.stderr.write(cfg.get("stderr", "user@host: Permission denied (publickey).\n"))
sys.exit(cfg.get("rc", 255))
'''


class PreCheck(unittest.TestCase):
    def setUp(self):
        self.dir = tempfile.mkdtemp()
        self.addCleanup(shutil.rmtree, self.dir, True)
        path = os.path.join(self.dir, "ssh")
        with open(path, "w") as f:
            f.write(FAKE_SSH.format(python=sys.executable))
        os.chmod(path, 0o755)
        self.blob = sshkey.public_blob(ti.UNLISTED)
        self.cfg = {"ssh_path": self.dir}
        self.spec = {"host": "nas.example.com", "port": 2222, "user": "ryan"}
        self.lines = ["[nas.example.com]:2222 " + sshkey.public_line(ti.NAS)]

    def run_mode(self, mode, **kw):
        with open(os.path.join(self.dir, "mode.json"), "w") as f:
            json.dump({"mode": mode, **kw}, f)
        out = execprecheck.check(self.spec, self.blob, self.lines, self.cfg, connect_ip="10.0.0.5",
                                 workdir_base=os.path.join(self.dir, "work"), wall_timeout=kw.get("wall", 20))
        try:
            with open(os.path.join(self.dir, "rec.json")) as f:
                rec = json.load(f)
        except FileNotFoundError:
            rec = None
        return out, rec

    def test_pk_ok_is_accepted_and_the_agent_never_signs(self):
        (res, detail), rec = self.run_mode("pk_ok")
        self.assertEqual((res, detail), ("accepted", "pk_ok"))
        ids = bytes.fromhex(rec["ids"])
        self.assertEqual((ids[0], int.from_bytes(ids[1:5], "big")), (12, 1))
        self.assertIn(self.blob, ids)                                      # the PUBLIC key only
        self.assertEqual(bytes.fromhex(rec["sign_reply"]), b"\x00\x00\x00\x01\x05"[4:])     # SSH_AGENT_FAILURE
        argv = rec["argv"]
        self.assertEqual(argv[-7:], ["-N", "-l", "ryan", "-p", "2222", "--", "nas.example.com"])   # N7: no command
        for opt in ("BatchMode=yes", "StrictHostKeyChecking=yes", "PreferredAuthentications=publickey",
                    "HostName=10.0.0.5", "HostKeyAlias=[nas.example.com]:2222", "IdentityFile=/dev/null"):
            self.assertIn(opt, argv)
        self.assertEqual(os.listdir(os.path.join(self.dir, "work")), [])  # the private directory is gone

    def test_permission_denied_without_a_sign_request_is_rejected(self):
        (res, detail), rec = self.run_mode("pk_rejected")
        self.assertEqual((res, detail), ("rejected", "permission_denied"))
        self.assertNotIn("sign_reply", rec)

    def test_anything_else_is_unknown(self):
        for kw in ({"stderr": "ssh: connect to host x: Connection reset\n"}, {"rc": 0, "stderr": ""},
                   {"rc": 1, "stderr": "Permission denied (publickey).\n"},
                   {"stderr": "@@@ REMOTE HOST IDENTIFICATION HAS CHANGED! Permission denied\n"}):
            (res, _), _ = self.run_mode("plain", **kw)
            self.assertEqual(res, "unknown", kw)
        (res, detail), _ = self.run_mode("sleep", wall=0.5)
        self.assertEqual((res, detail), ("unknown", "timeout"))

    def test_stderr_is_read_into_a_bounded_buffer(self):
        # review S10: a flood on stderr is capped (and stops ssh), never read whole into memory
        seen, real = [], execrun._Capped

        def capped(pipe, cap, on_over):
            c = real(pipe, cap, on_over)
            seen.append(c)
            return c
        with mock.patch.object(execrun, "_Capped", capped):
            (res, detail), _ = self.run_mode("plain", stderr="x" * 400000 + "Permission denied (publickey).\n")
        self.assertEqual((res, detail), ("unknown", "ssh_failed"))
        (c,) = seen
        self.assertTrue(c.over)
        self.assertLessEqual(len(c.buf), execprecheck.STDERR_CAP)

    def test_no_ssh_or_no_pin_is_unknown_and_runs_nothing(self):
        self.assertEqual(execprecheck.check(self.spec, self.blob, self.lines, {"ssh_path": "/nonexistent"}),
                         ("unknown", "no_ssh"))
        self.assertEqual(execprecheck.check(self.spec, self.blob, [], self.cfg), ("unknown", "host_not_pinned"))

    def test_the_agent_holds_no_private_key_and_its_socket_is_private(self):
        d = tempfile.mkdtemp()
        self.addCleanup(shutil.rmtree, d, True)
        with mock.patch.object(os, "umask", side_effect=AssertionError("os.umask is process-wide (review M4)")):
            a = execprecheck.RefusingAgent(os.path.join(d, "a"), self.blob)
        try:
            self.assertEqual(stat.S_IMODE(os.stat(os.path.join(d, "a")).st_mode) & 0o077, 0)
            self.assertEqual({k for k in vars(a) if "key" in k.lower() or "priv" in k.lower()}, set())
            self.assertEqual(a.signatures, 0)
        finally:
            a.close()


class FlowBase(ti.ExecBase):
    def setUp(self):
        super().setUp()
        self.enable(max_pending_per_client=20)
        self.prechecked = []
        self.broker.exec_precheck = lambda req, fp, addr: (self.prechecked.append((req.spec["host"], fp)) or
                                                           (self.precheck[0], self.precheck[1], False))

    def answer(self, **body):
        code, b = self.ask(**body)
        self.assertEqual(code, 202, b)
        rid = json.loads(b)["id"]
        self.assertTrue(self.broker._by_id[rid].exec_settled.wait(10))   # the check is done: the answer is known
        return rid, json.loads(self.api("GET", f"/v1/requests/{rid}?wait=0", key=self.agent.secret)[1])


class Flow(FlowBase):

    def test_a_rejected_account_is_answered_and_nobody_is_asked(self):
        self.precheck[:] = ["rejected", "permission_denied"]
        sent = len(self.notifier.notifications)
        rid, got = self.answer()
        u = got["unreachable"]
        self.assertEqual((got["status"], got["label"], u["stage"], u["reason"]),
                         ("released", "unreachable", "before_approval", "account_rejected"))
        self.assertIn("--user", u["hint"])
        self.assertEqual(len(self.notifier.notifications), sent)
        self.assertEqual(self.broker.pending(), [])
        self.assertEqual(self.ran, [])
        pc = self.events("exec_auth_precheck")[-1]
        self.assertEqual((pc["result"], pc["host"], pc["account"], pc["cached"]),
                         ("rejected", "nas.example.com", "ryan", False))
        ev = self.events("exec_unreachable")[-1]
        self.assertEqual((ev["stage"], ev["reason"], ev["auth_precheck"]), ("before_approval", "account_rejected", "rejected"))
        for e in ("exec_unreachable", "exec_auth_precheck", "exec_probe_burst"):
            self.assertIn(e, audit_api.HIDDEN)

    def test_accepted_or_unknown_goes_on_to_the_human(self):
        for res in ("accepted", "unknown"):
            self.precheck[:] = [res, "x"]
            rid, got = self.answer()
            self.assertEqual(got, {"status": "pending", "error": None}, res)

    def test_only_pinned_hosts_are_prechecked_and_it_can_be_turned_off(self):
        self.answer(host=NEW)                                           # a new host goes to the human for trust
        self.assertEqual(self.prechecked, [])
        self.answer()
        self.assertEqual(self.prechecked, [("nas.example.com", ti.probe_result(ti.NAS)["fingerprint"])])
        self.enable(max_pending_per_client=20, auth_precheck=False)
        self.answer()
        self.assertEqual(len(self.prechecked), 1)

    def test_while_the_precheck_runs_the_request_is_checking_and_cannot_be_decided(self):
        # review S9: the probe stays "checking" until the account pre-check is done
        import threading
        started, go = threading.Event(), threading.Event()

        def slow(req, fp, addr):
            started.set()
            go.wait(10)
            return "accepted", "pk_ok", False
        self.broker.exec_precheck = slow
        code, b = self.ask_raw()
        self.assertEqual(code, 202, b)
        rid = json.loads(b)["id"]
        self.assertTrue(started.wait(10))
        req = self.broker._by_id[rid]
        self.assertEqual(req.spec["probe"], "checking")
        self.assertEqual(json.loads(self.api("GET", f"/v1/requests/{rid}?wait=0", key=self.agent.secret)[1])["status"],
                         "checking")
        self.assertNotEqual(self.broker.decide_via("dashboard", rid, "approve", "alice")[0], 200)
        self.assertEqual(req.status, "pending")
        go.set()
        self.assertTrue(req.exec_settled.wait(10))
        self.assertEqual(req.spec["probe"], "ready")
        self.assertEqual(json.loads(self.api("GET", f"/v1/requests/{rid}?wait=0", key=self.agent.secret)[1])["status"],
                         "pending")

    def test_a_precheck_that_raises_is_unknown(self):
        def boom(req, fp, addr):
            raise RuntimeError("S3CR3T")
        self.broker.exec_precheck = boom
        _, got = self.answer()
        self.assertEqual(got["status"], "pending")
        self.assertNotIn("S3CR3T", open(self.audit).read())

    def test_results_are_cached_and_a_refusal_after_approval_is_remembered(self):
        self.broker.exec_precheck = self.broker._exec_precheck         # the real one, with the ssh part replaced
        with mock.patch.object(execprecheck, "check", return_value=("accepted", "pk_ok")) as chk:
            self.answer()
            self.answer()
            self.assertEqual(chk.call_count, 1)
            self.assertEqual([e["cached"] for e in self.events("exec_auth_precheck")], [False, True])
            # the login is refused after approval (locked account): stage after_approval, and the cache learns it
            req = list(self.broker._by_id.values())[-1]
            req.spec["host_fp"] = ti.probe_result(ti.NAS)["fingerprint"]
            out = self.broker._exec_after_approval(req, {"exit_code": None, "stdout": "", "stderr": "",
                                                         "truncated": False, "label": "auth_failed"})
            self.assertEqual((out["unreachable"]["stage"], out["unreachable"]["reason"]),
                             ("after_approval", "account_refused"))
            _, got = self.answer()
            self.assertEqual(got["unreachable"]["reason"], "account_rejected")      # answered before asking now
            self.assertEqual(chk.call_count, 1)
            for k in list(self.broker._precheck_cache):                         # the refusal is kept 1 minute only
                self.broker._precheck_cache[k] = (self.broker._precheck_cache[k][0], 0)
            _, got = self.answer()
            self.assertEqual(got["status"], "pending")
            self.assertEqual(chk.call_count, 2)

    def test_cycling_account_names_is_limited_per_server_and_then_the_human_is_asked(self):
        self.broker.exec_precheck = self.broker._exec_precheck
        with mock.patch.object(execprecheck, "check", return_value=("rejected", "permission_denied")) as chk:
            got = [self.answer(user=f"guess{i}")[1] for i in range(7)]
        n = self.broker.PRECHECK_PER_SERVER
        self.assertEqual(chk.call_count, n)                         # one server contact per allowed check, no more
        self.assertEqual([g["unreachable"]["reason"] for g in got[:n]], ["account_rejected"] * n)
        self.assertEqual([g["status"] for g in got[n:]], ["pending"] * (7 - n))     # past the limit: asked as before
        self.assertEqual([e["detail"] for e in self.events("exec_auth_precheck")][n:], ["rate_limited"] * (7 - n))

    def test_a_client_past_its_limit_does_not_spend_the_servers_budget(self):
        # review N7: the client limiter is checked first
        self.broker.exec_precheck = self.broker._exec_precheck
        with mock.patch.object(self.broker._exec_prober.limiter, "allow", return_value=False), \
                mock.patch.object(self.broker._precheck_limiter, "allow", return_value=True) as server, \
                mock.patch.object(execprecheck, "check") as chk:
            _, got = self.answer()
        self.assertEqual(got["status"], "pending")
        self.assertEqual((server.call_count, chk.call_count), (0, 0))
        self.assertEqual(self.events("exec_auth_precheck")[-1]["detail"], "rate_limited")

    def test_command_failures_are_not_unreachable(self):
        req = self.broker._by_id[self.pending()]
        for label in ("timeout", "output_cap", "internal", None):
            out = {"exit_code": None, "stdout": "", "stderr": "", "truncated": False, "label": label}
            self.assertIs(self.broker._exec_after_approval(req, out), out)

    def test_a_burst_of_unreachable_answers_is_audited_once(self):
        self.servers.table[(NEW, 22)] = {"label": "unreachable"}
        for _ in range(12):
            self.answer(host=NEW)
        burst = self.events("exec_probe_burst")
        self.assertEqual(len(burst), 1)
        self.assertEqual((burst[0]["client_id"], burst[0]["count"]), (self.agent.id, 11))

    def test_a_burst_shows_on_the_clients_tab(self):
        from secret_broker import clientspage
        self.assertNotIn("exec probe burst", clientspage.section(self.broker, "csrf"))
        self.servers.table[(NEW, 22)] = {"label": "unreachable"}
        for _ in range(11):
            self.answer(host=NEW)
        self.assertEqual(self.broker.probe_bursts[self.agent.id][1], 11)
        self.assertIn("exec probe burst", clientspage.section(self.broker, "csrf"))
        t, n = self.broker.probe_bursts[self.agent.id]
        self.broker.probe_bursts[self.agent.id] = (t - clientspage.BURST_SHOWN_S - 1, n)
        self.assertNotIn("exec probe burst", clientspage.section(self.broker, "csrf"))

    def test_the_probe_rate_limit_still_applies(self):
        self.servers.table[(NEW, 22)] = {"label": "rate_limited"}
        _, got = self.answer(host=NEW)
        self.assertEqual(got["unreachable"]["reason"], "rate_limited")


class History(FlowBase):
    def test_requests_that_never_reached_the_human_are_behind_a_filter(self):
        self.servers.table[(NEW, 22)] = {"label": "unreachable"}
        rid, _ = self.answer(host=NEW)
        asked = self.pending()
        self.broker.decide_via("dashboard", asked, "deny", "alice")
        ids = [r["id"] for r in self.broker.history.rows()]
        self.assertIn(asked, ids)
        self.assertNotIn(rid, ids)
        row = next(r for r in self.broker.history.rows(unasked=True) if r["id"] == rid)
        self.assertEqual((row["outcome"], row["error"]), ("unreachable", "could not reach the server: no answer"))
        self.assertEqual([r["id"] for r in self.broker.history.rows(outcome="unreachable")], [rid])
        page = self.get("/?view=all")[1]
        self.assertIn("show requests that never reached you", page)
        self.assertNotIn(f"data-id='{rid}'", page)
        self.assertIn(f"data-id='{rid}'", self.get("/?view=all&unasked=1")[1])

    def test_a_server_unreachable_after_approval_keeps_its_error_on_the_approved_row(self):
        # review S11: the "approved" line that follows exec_unreachable (after_approval) must not clear the error
        def run(req):
            req.spec["host_fp"] = ti.probe_result(ti.NAS)["fingerprint"]
            return self.broker._exec_after_approval(req, {"exit_code": None, "stdout": "", "stderr": "",
                                                          "truncated": False, "label": "auth_failed"})
        self.broker._exec_run = run
        rid = self.pending()
        self.broker.decide_via("dashboard", rid, "approve", "alice")
        self.broker._by_id[rid].done.wait(10)
        self.assertTrue(self.events("exec_unreachable"))
        row = next(r for r in self.broker.history.rows() if r["id"] == rid)
        self.assertEqual(row["outcome"], "approved")
        self.assertEqual(row["error"], "could not reach the server: account refused")


if __name__ == "__main__":
    unittest.main()
