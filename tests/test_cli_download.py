"""`asb http ... -o FILE` in the Rust client, run as the real binary against a real broker and a local upstream
(the generating `Big` server of test_downloads_relay). FILE is replaced only after the broker has said the
download was `complete` with exactly the bytes received: a cut body, a credential hit or a broken connection
leaves FILE as it was and no temporary file behind. The Python client (client/asb) is not involved.

A second part runs the binary against a tiny fake broker whose relay closes in the MIDDLE of a chunk's data, the
case ureq reads as a clean end: the broker's recorded outcome is what decides.
"""
import _fast  # noqa: F401  (test-only: prompt server shutdown, fake-clock helpers)
import glob
import hashlib
import json
import os
import shutil
import stat
import subprocess
import sys
import tempfile
import threading
import unittest
from http.server import BaseHTTPRequestHandler, ThreadingHTTPServer

sys.path.insert(0, os.path.dirname(__file__))
sys.path.insert(0, os.path.join(os.path.dirname(__file__), ".."))
import test_downloads_relay as tdr  # noqa: E402
import test_sessions as ts  # noqa: E402

ROOT = os.path.join(os.path.dirname(os.path.abspath(__file__)), "..")
MB = tdr.MB
ORIGINAL = b"ORIGINAL-FILE-CONTENT-kept-intact\n"
BINARY = None


def build():
    global BINARY
    if BINARY is None:
        r = subprocess.run(["cargo", "build", "-q", "-p", "asb-cli"], cwd=ROOT, capture_output=True, text=True)
        if r.returncode:
            raise unittest.SkipTest("cargo build failed: " + r.stderr[-300:])
        BINARY = os.path.join(ROOT, "target", "debug", "asb")
    return BINARY


def leftovers(directory):
    return glob.glob(os.path.join(directory, ".*.asb-*"))


def run(base, key, args, extra_env=None):
    env = {"PATH": os.environ["PATH"], "HOME": tempfile.mkdtemp(), "SECRET_BROKER_URL": base,
           "SECRET_BROKER_KEY": key, **(extra_env or {})}
    return subprocess.run([build(), *args], env=env, capture_output=True, timeout=120)


@unittest.skipUnless(shutil.which("cargo"), "needs a Rust toolchain")
class CliDownload(tdr.DBase):
    @classmethod
    def setUpClass(cls):
        super().setUpClass()
        build()

    def setUp(self):
        super().setUp()
        self.tmp = tempfile.mkdtemp()
        self.addCleanup(shutil.rmtree, self.tmp, True)
        self.file = os.path.join(self.tmp, "out.bin")

    def asb(self, path, *extra, env=None):
        return run(self.base, ts.KEY, ["http", "unifi", "GET", self.burl(path), *extra], env)

    def requested(self):
        return self.events("requested")

    def test_download_32mb_exact(self):
        n = 32 * MB
        want = hashlib.sha256(tdr.body_bytes(n, 7)).hexdigest()
        p = self.asb(f"/b/{n}/7", "-o", self.file)
        self.assertEqual(p.returncode, 0, p.stderr)
        self.assertEqual(p.stdout, b"")
        with open(self.file, "rb") as f:
            self.assertEqual(hashlib.sha256(f.read()).hexdigest(), want)
        self.assertIn(b"HTTP 200\n", p.stderr)
        self.assertIn(f"asb: wrote {n} bytes to {self.file}".encode(), p.stderr)
        self.assertEqual(stat.S_IMODE(os.stat(self.file).st_mode), 0o600)
        self.assertEqual(leftovers(self.tmp), [])
        self.assertTrue(self.requested()[-1]["download"])

    def test_abort_leaves_existing_file(self):
        with open(self.file, "wb") as f:
            f.write(ORIGINAL)
        os.chmod(self.file, 0o644)
        p = self.asb(f"/b/{2 * MB}/11/plant={MB}", "-o", self.file)
        self.assertEqual(p.returncode, 3, p.stderr)
        self.assertIn(b"asb: download aborted: the response contained the credential; nothing was written",
                      p.stderr)
        with open(self.file, "rb") as f:
            self.assertEqual(f.read(), ORIGINAL)
        self.assertEqual(stat.S_IMODE(os.stat(self.file).st_mode), 0o644)
        self.assertEqual(leftovers(self.tmp), [])
        self.assertNotIn(ts.PASSWORD.encode(), p.stderr + p.stdout)

    def test_abort_without_an_existing_file_creates_none(self):
        p = self.asb(f"/b/{MB}/11/plant=1000", "-o", self.file)
        self.assertEqual(p.returncode, 3, p.stderr)
        self.assertFalse(os.path.exists(self.file))
        self.assertEqual(os.listdir(self.tmp), [])

    def test_dash_o_stdout(self):
        n = 3 * MB + 17
        p = self.asb(f"/b/{n}/9", "-o", "-")
        self.assertEqual(p.returncode, 0, p.stderr)
        self.assertEqual(p.stdout, tdr.body_bytes(n, 9))
        self.assertIn(b"HTTP 200\n", p.stderr)
        self.assertIn(f"asb: wrote {n} bytes to stdout".encode(), p.stderr)

    def test_dash_o_stdout_abort_exits_3(self):
        p = self.asb(f"/b/{2 * MB}/11/plant={MB}", "-o", "-")
        self.assertEqual(p.returncode, 3, p.stderr)
        self.assertIn(b"asb: download aborted: the response contained the credential", p.stderr)
        self.assertNotIn(ts.PASSWORD.encode(), p.stdout)
        self.assertEqual(p.stdout, tdr.body_bytes(MB, 11)[:len(p.stdout)])     # a clean prefix at most

    def test_dash_o_stdout_into_a_reader_that_stops_early_is_an_abort_not_a_signal(self):
        env = {"PATH": os.environ["PATH"], "HOME": tempfile.mkdtemp(), "SECRET_BROKER_URL": self.base,
               "SECRET_BROKER_KEY": ts.KEY}
        p = subprocess.Popen([build(), "http", "unifi", "GET", self.burl(f"/b/{8 * MB}/12"), "-o", "-"], env=env,
                             stdout=subprocess.PIPE, stderr=subprocess.PIPE)
        self.assertEqual(len(p.stdout.read(100)), 100)
        p.stdout.close()                                    # like `| head -c 100`
        err = p.stderr.read()
        self.assertEqual(p.wait(60), 3, err)                # not killed by SIGPIPE (-13)
        self.assertIn(b"asb: download aborted: cannot write stdout", err)

    def test_upstream_404_is_written_and_exits_22(self):
        p = self.asb("/b/5000/5/code=404", "-o", self.file)
        self.assertEqual(p.returncode, 22, p.stderr)
        self.assertIn(b"HTTP 404\n", p.stderr)
        with open(self.file, "rb") as f:
            self.assertEqual(f.read(), tdr.body_bytes(5000, 5))

    def test_json_capture_with_o_refused(self):
        sid = self.open(hosts=[f"127.0.0.1:{self.bport}"])
        p = self.asb("/b/10/1", "--session", sid, "--capture", "X=json:$.a", "-o", self.file)
        self.assertEqual(p.returncode, 2, p.stderr)
        self.assertIn(b"-o", p.stderr)
        self.assertFalse(os.path.exists(self.file))
        self.assertEqual(os.listdir(self.tmp), [])
        self.assertEqual([r for r in self.requested() if r.get("download")], [])

    def test_a_directory_as_the_target_is_a_usage_error_before_any_request(self):
        before = len(self.requested())
        d = os.path.join(self.tmp, "adir")
        os.mkdir(d)
        p = self.asb("/b/10/1", "-o", d)
        self.assertEqual(p.returncode, 2, p.stderr)
        self.assertIn(b"is a directory", p.stderr)
        self.assertEqual(os.listdir(d), [])
        self.assertEqual(len(self.requested()), before)

    def test_unwritable_directory_fails_before_any_request(self):
        before = len(self.requested())
        p = self.asb("/b/10/1", "-o", os.path.join(self.tmp, "missing", "out.bin"))
        self.assertEqual(p.returncode, 3, p.stderr)
        self.assertIn(b"asb: cannot write", p.stderr)
        self.assertEqual(len(self.requested()), before)

    def test_session_download(self):
        sid = self.open(hosts=[f"127.0.0.1:{self.bport}"])
        s = self.sess(sid)
        n = 300000
        p = self.asb(f"/b/{n}/8/setcookie", "-o", self.file, "--capture", "TOK=header:X-Token",
                     "--capture", "GONE=header:X-Absent", env={"ASB_SESSION": sid})
        self.assertEqual(p.returncode, 0, p.stderr)
        # the same note as an in-memory session call: calls left, what was captured and what was not
        self.assertRegex(p.stderr, rb"asb: session: \d+ calls left, \d+s left; captured TOK; NOT captured \(not found\) GONE")
        self.assertNotIn(tdr.TOKEN_VAL.encode(), p.stderr + p.stdout)
        with open(self.file, "rb") as f:
            self.assertEqual(f.read(), tdr.body_bytes(n, 8))
        self.assertEqual(s.calls, 1)
        self.assertEqual(s.jar.get("127.0.0.1", "DL", False)[0], tdr.COOKIE_VAL)
        self.assertNotIn(tdr.COOKIE_VAL.encode(), p.stderr + p.stdout)
        self.assertEqual(leftovers(self.tmp), [])


@unittest.skipUnless(shutil.which("cargo"), "needs a Rust toolchain")
class CliDownloadLimits(tdr.DBase):
    def tweak(self, cfg):
        super().tweak(cfg)
        cfg["downloads"] = {"max_bytes": 2 * MB}

    def test_declared_too_large_is_refused_before_the_body(self):
        tmp = tempfile.mkdtemp()
        self.addCleanup(shutil.rmtree, tmp, True)
        out = os.path.join(tmp, "big.bin")
        p = run(self.base, ts.KEY, ["http", "unifi", "GET", self.burl(f"/b/{5 * MB}/5"), "-o", out])
        self.assertEqual(p.returncode, 3, p.stderr)
        self.assertIn(b"asb: download aborted: the response is larger than the broker's download limit; "
                      b"nothing was written", p.stderr)
        self.assertEqual(os.listdir(tmp), [])


@unittest.skipUnless(shutil.which("cargo"), "needs a Rust toolchain")
class CliPlanDownload(tdr.BigMixin, tdr.plan_base.PBase):
    secret = tdr.plan_base.SVC_VALUE.encode()

    def setUp(self):
        super().setUp()
        self.start_big()
        self.tmp = tempfile.mkdtemp()
        self.addCleanup(shutil.rmtree, self.tmp, True)

    def test_plan_download(self):
        pid = self.approve(self.manifest(rules=[self.read_rule(port=self.bport, path_prefix="/b", max_uses=2)]))
        out = os.path.join(self.tmp, "p.bin")
        p = run(self.base, self.cs, ["http", "svc", "GET", self.burl("/b/300000/9"), "-H",
                                     "Authorization: Bearer {{SVC_TOKEN}}", "-o", out], {"ASB_PLAN": pid})
        self.assertEqual(p.returncode, 0, p.stderr)
        with open(out, "rb") as f:
            self.assertEqual(f.read(), tdr.body_bytes(300000, 9))
        self.assertEqual(self.broker.plans._plans[pid].inflight, 0)
        # a cut under the plan: exit 3, nothing kept
        p = run(self.base, self.cs, ["http", "svc", "GET", self.burl(f"/b/{MB}/9/plant=1000"), "-H",
                                     "Authorization: Bearer {{SVC_TOKEN}}", "-o", out], {"ASB_PLAN": pid})
        self.assertEqual(p.returncode, 3, p.stderr)
        self.assertIn(b"the response contained the credential", p.stderr)
        with open(out, "rb") as f:
            self.assertEqual(f.read(), tdr.body_bytes(300000, 9))
        self.assertEqual(leftovers(self.tmp), [])
        self.assertNotIn(self.secret, p.stderr + p.stdout)

    def _dl(self, pid, out):
        return run(self.base, self.cs, ["http", "svc", "GET", self.burl("/b/1000/9"), "-H",
                                        "Authorization: Bearer {{SVC_TOKEN}}", "-o", out], {"ASB_PLAN": pid})

    def test_plan_ended_at_pickup_exits_7_and_writes_nothing(self):
        pid = self.approve(self.manifest(rules=[self.read_rule(port=self.bport, path_prefix="/b", max_uses=2)]))
        out = os.path.join(self.tmp, "p.bin")
        real = self.broker._read_env

        def read_then_revoke(req):              # the plan is revoked while the relay reads the vault
            env = real(req)
            self.broker.plans.revoke(pid, "alice")
            return env
        with tdr.mock.patch.object(self.broker, "_read_env", read_then_revoke):
            p = self._dl(pid, out)
        self.assertEqual(p.returncode, 7, p.stderr)
        self.assertIn(b"the plan or this client ended", p.stderr)
        self.assertNotIn(b"connection failed", p.stderr)
        self.assertFalse(os.path.exists(out))
        self.assertEqual(leftovers(self.tmp), [])
        rid = self.events("http_download_ticket")[-1]["id"]
        # the relay audits the outcome in its `finally`, after the refusal reached the client: asb may exit first
        finished = lambda: [e["outcome"] for e in self.events("http_download_finished") if e["id"] == rid]  # noqa: E731
        _fast.wait_until(finished, what="http_download_finished")
        self.assertEqual(finished(), ["refused"])

    def test_plan_request_no_longer_matching_at_pickup_exits_8(self):
        pid = self.approve(self.manifest(rules=[self.read_rule(port=self.bport, path_prefix="/b", max_uses=2)]))
        out = os.path.join(self.tmp, "p.bin")

        def no_match(done, r):
            raise tdr.plans_mod.NoMatch("path")
        with tdr.mock.patch.object(tdr.plans_mod, "assert_sent_is_matched", no_match):
            p = self._dl(pid, out)
        self.assertEqual(p.returncode, 8, p.stderr)
        self.assertIn(b"no longer matches the plan", p.stderr)
        self.assertFalse(os.path.exists(out))
        self.assertEqual(leftovers(self.tmp), [])


# -- a fake broker whose relay cuts inside a chunk -------------------------------------------------------------

FAKE_KEY = "asbc1_FAKE-KEY-for-the-cut-test"
DECLARED = 0x10000          # the chunk the fake relay starts and never finishes
PARTIAL = 1000


class FakeBroker(BaseHTTPRequestHandler):
    """POST /v1/requests: approved at once. The first poll hands a ticket; GET .../body sends the start of one
    64 KiB chunk and closes; later polls answer `released` with `outcome` (the test's choice)."""
    protocol_version = "HTTP/1.1"

    def log_message(self, *a):
        pass

    def _json(self, code, obj):
        raw = json.dumps(obj).encode()
        self.send_response(code)
        self.send_header("Content-Type", "application/json")
        self.send_header("Content-Length", str(len(raw)))
        self.end_headers()
        self.wfile.write(raw)

    def do_POST(self):
        n = int(self.headers.get("Content-Length") or 0)
        body = json.loads(self.rfile.read(n))
        self.server.st["posted"].append(body)
        self._json(202, {"id": "req-cut-1", "status": "approved", "expires_in": 60})

    def do_GET(self):
        st = self.server.st
        st["gets"].append(self.path)
        if self.path.startswith("/v1/requests/req-cut-1/body"):
            if self.headers.get("X-Asb-Ticket") != "TICKET-for-the-cut-test":
                return self._json(404, {"error": "unknown request"})
            self.close_connection = True
            self.wfile.write(b"HTTP/1.1 200 OK\r\nContent-Type: application/octet-stream\r\n"
                             b"Transfer-Encoding: chunked\r\nConnection: close\r\nX-Asb-Upstream-Status: 200\r\n"
                             b"X-Asb-Upstream-Headers: {}\r\n\r\n")
            self.wfile.write(b"%x\r\n" % DECLARED + b"P" * PARTIAL)        # mid-chunk, then close
            self.wfile.flush()
            return None
        if self.path.startswith("/v1/requests/req-cut-1"):
            if not st["delivered"]:
                st["delivered"] = True
                return self._json(200, {"status": "approved", "download": {"ticket": "TICKET-for-the-cut-test"}})
            st["polls"] += 1
            if st["polls"] <= st["nulls"]:          # recorded but not settled yet: the broker answers null
                return self._json(200, {"status": "released", "download_outcome": None})
            return self._json(200, {"status": "released", "download_outcome": st["outcome"]})
        return self._json(404, {"error": "not found"})


@unittest.skipUnless(shutil.which("cargo"), "needs a Rust toolchain")
class MidChunkCut(unittest.TestCase):
    @classmethod
    def setUpClass(cls):
        build()

    def start(self, outcome, nulls=0):
        srv = ThreadingHTTPServer(("127.0.0.1", 0), FakeBroker)
        srv.daemon_threads = True
        srv.st = {"posted": [], "gets": [], "delivered": False, "outcome": outcome, "nulls": nulls, "polls": 0}
        threading.Thread(target=srv.serve_forever, daemon=True).start()
        self.addCleanup(srv.server_close)
        self.addCleanup(srv.shutdown)
        return srv, f"http://127.0.0.1:{srv.server_address[1]}"

    def test_cut_inside_a_chunk_leaves_file_untouched(self):
        cases = {"no outcome recorded": None,
                 "client_gone": {"outcome": "client_gone", "bytes": PARTIAL},
                 "complete with another count": {"outcome": "complete", "bytes": DECLARED},
                 "an unknown label": {"outcome": "something_new", "bytes": PARTIAL},
                 "not an object": "complete"}
        for name, outcome in cases.items():
            with self.subTest(name):
                srv, base = self.start(outcome)
                tmp = tempfile.mkdtemp()
                self.addCleanup(shutil.rmtree, tmp, True)
                path = os.path.join(tmp, "data.bin")
                with open(path, "wb") as f:
                    f.write(ORIGINAL)
                p = run(base, FAKE_KEY, ["http", "fake", "GET", "https://example.test/x", "-o", path])
                self.assertEqual(p.returncode, 3, p.stderr)
                self.assertIn(b"asb: download aborted: the transfer was interrupted; nothing was written", p.stderr)
                with open(path, "rb") as f:
                    self.assertEqual(f.read(), ORIGINAL)
                self.assertEqual(sorted(os.listdir(tmp)), ["data.bin"])
                self.assertIs(srv.st["posted"][0]["download"], True)
                self.assertIn("/v1/requests/req-cut-1?wait=10", srv.st["gets"])     # it asked the broker

    def test_cut_inside_a_chunk_to_stdout_exits_3(self):
        srv, base = self.start(None)
        p = run(base, FAKE_KEY, ["http", "fake", "GET", "https://example.test/x", "-o", "-"])
        self.assertEqual(p.returncode, 3, p.stderr)
        self.assertIn(b"asb: download aborted: the transfer was interrupted", p.stderr)

    def test_a_null_outcome_is_asked_again_up_to_three_polls(self):
        for nulls, kept in ((2, True), (3, False)):
            with self.subTest(nulls=nulls):
                srv, base = self.start({"outcome": "complete", "bytes": PARTIAL}, nulls=nulls)
                tmp = tempfile.mkdtemp()
                self.addCleanup(shutil.rmtree, tmp, True)
                path = os.path.join(tmp, "data.bin")
                p = run(base, FAKE_KEY, ["http", "fake", "GET", "https://example.test/x", "-o", path])
                self.assertEqual(p.returncode, 0 if kept else 3, p.stderr)
                self.assertEqual(os.path.exists(path), kept)
                self.assertEqual(srv.st["polls"], 3)

    def test_broker_vouching_for_the_received_count_is_accepted(self):
        """The rule is the broker's word plus the count, not EOF: a `complete` record of exactly the bytes that
        arrived is a whole body (the broker sent no more)."""
        srv, base = self.start({"outcome": "complete", "bytes": PARTIAL})
        tmp = tempfile.mkdtemp()
        self.addCleanup(shutil.rmtree, tmp, True)
        path = os.path.join(tmp, "data.bin")
        p = run(base, FAKE_KEY, ["http", "fake", "GET", "https://example.test/x", "-o", path])
        self.assertEqual(p.returncode, 0, p.stderr)
        with open(path, "rb") as f:
            self.assertEqual(f.read(), b"P" * PARTIAL)


@unittest.skipUnless(shutil.which("cargo"), "needs a Rust toolchain")
class HelpText(unittest.TestCase):
    def test_help_http_describes_o(self):
        p = subprocess.run([build(), "help", "http"], capture_output=True, timeout=30)
        self.assertIn(b"-o FILE", p.stdout + p.stderr)


if __name__ == "__main__":
    unittest.main()
