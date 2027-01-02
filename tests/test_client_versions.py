"""Which version of `asb` a client runs, and when to recommend an upgrade (secret_broker/clientver.py).

The version arrives in the client's own `User-Agent`, so it is untrusted text: only a bounded, digits-and-dots
version is ever kept; anything else is "unknown", which is shown as such and never flagged as outdated.
"""
import _fast  # noqa: F401  (test-only: prompt server shutdown, fake-clock helpers)
import http.server
import json
import os
import re
import shutil
import subprocess
import sys
import tempfile
import threading
import unittest

sys.path.insert(0, os.path.dirname(__file__))
sys.path.insert(0, os.path.join(os.path.dirname(__file__), ".."))
from secret_broker import clientver  # noqa: E402

ROOT = os.path.join(os.path.dirname(__file__), "..")


class Parse(unittest.TestCase):
    def test_reads_the_version_the_cli_sends(self):
        for ua, want in (("asb/1.1 (+https://github.com/rgregg/agent-secret-broker)", "1.1"),
                         ("asb/1 (+https://example.com)", "1"), ("asb/2.10.3", "2.10.3"), ("asb/1.2.3.4 x", "1.2.3.4")):
            self.assertEqual(clientver.parse_user_agent(ua), want, ua)

    def test_anything_else_is_unknown(self):
        for ua in (None, "", 5, b"asb/1", "curl/8.0", "Mozilla/5.0 asb/1.1", "asb/", "asb/x", "asb/1.", "asb/1..2",
                   "asb/1.2.3.4.5", "asb/99999", "asb/1.1<script>", "asb/1.1\x00", "ASB/1.1", " asb/1.1",
                   "asb/" + "9" * 5, "asb/1." + "9" * 5, "asb/1" + "." * 500):
            self.assertEqual(clientver.parse_user_agent(ua), "", repr(ua))

    def test_the_sudo_helper_is_read_as_its_own_program(self):
        ua = "asb-root-exec/0.1.0 (+https://github.com/rgregg/agent-secret-broker)"
        self.assertEqual(clientver.parse_client(ua), (clientver.HELPER, "0.1.0"))
        self.assertEqual(clientver.parse_client("asb/1.4 (+x)"), (clientver.ASB, "1.4"))
        self.assertEqual(clientver.parse_user_agent(ua), "")             # never taken for an `asb` version
        for bad in ("asb-root-exec/", "asb-root-exec/x", "asb-client/0.1.0", "asb-root-exec/1.2.3.4.5", None,
                    "ASB-ROOT-EXEC/1", "asb-root-exec/1<b>"):
            self.assertEqual(clientver.parse_client(bad), ("", ""), repr(bad))

    def test_a_helper_is_never_judged_outdated(self):
        self.assertIsNone(clientver.judge("0.1.0", clientver.HELPER, "1.4"))
        self.assertTrue(clientver.judge("1.2", clientver.ASB, "1.4"))
        self.assertTrue(clientver.judge("1.2", "", "1.4"))               # a record from before client_kind
        self.assertIsNone(clientver.judge("1.2", clientver.ASB, None))

    def test_the_helpers_user_agent_is_the_one_parsed(self):
        rs = open(os.path.join(ROOT, "crates/asb-root-exec/src/lib.rs")).read()
        m = re.search(r'pub const USER_AGENT: &str = concat!\(\s*"asb-root-exec/",\s*env!\("CARGO_PKG_VERSION"\),', rs)
        self.assertIsNotNone(m, "the helper's User-Agent must be asb-root-exec/<its crate version>")
        self.assertIn("Client::with_user_agent(cfg, USER_AGENT)", rs)
        self.assertNotIn("Client::new(", rs)
        # the helper's crate version (the workspace's) is one the broker parses: a `-rc1` suffix would not be
        crate = open(os.path.join(ROOT, "crates/asb-root-exec/Cargo.toml")).read()
        self.assertRegex(crate, r"(?m)^version\.workspace = true$")
        ws = re.search(r'(?ms)^\[workspace\.package\]\s*\nversion = "([^"]+)"', open(os.path.join(ROOT, "Cargo.toml")).read())
        self.assertIsNotNone(ws)
        v = ws.group(1)
        self.assertEqual(clientver.parse_client(f"asb-root-exec/{v} (+https://x)"), (clientver.HELPER, v))

    def test_what_is_kept_is_digits_dots_and_short(self):
        for ua in ("asb/1.1 " + "A" * 5000, "asb/1.1 " + "<b>" * 100):
            v = clientver.parse_user_agent(ua)
            self.assertEqual(v, "1.1")
            self.assertRegex(v, r"^[0-9.]{1,24}$")


class Compare(unittest.TestCase):
    def test_ordering_is_numeric_not_textual(self):
        self.assertTrue(clientver.outdated("1.9", "1.10"))
        self.assertFalse(clientver.outdated("1.10", "1.9"))
        self.assertTrue(clientver.outdated("1", "1.1"))
        self.assertFalse(clientver.outdated("1.1", "1.1"))
        self.assertFalse(clientver.outdated("1.1.0", "1.1"))
        self.assertFalse(clientver.outdated("2", "1.1"))
        self.assertTrue(clientver.outdated("0.9.9", "1"))

    def test_unknown_is_never_outdated(self):
        for v in ("", None, "dev", "1.x", "abc", "1..2"):
            self.assertIsNone(clientver.outdated(v, "1.1"), v)

    def test_no_threshold_means_no_flag(self):
        self.assertIsNone(clientver.outdated("0.1", None))
        self.assertIsNone(clientver.outdated("0.1", ""))
        self.assertIsNone(clientver.outdated("0.1", "none"))

    def test_label(self):
        self.assertEqual(clientver.label(""), "unknown")
        self.assertEqual(clientver.label("1.1"), "1.1")


class ConfigKey(unittest.TestCase):
    def test_min_version_parses(self):
        from secret_broker import clients as clients_mod
        self.assertEqual(clients_mod.parse_config({})["min_version"], None)
        self.assertEqual(clients_mod.parse_config({"clients": {"min_version": "1.2"}})["min_version"], "1.2")
        self.assertEqual(clients_mod.parse_config({"clients": {"min_version": "none"}})["min_version"], "none")
        for bad in (5, "x", "1.", "", None, ["1"], "1.2.3.4.5", "v1.2"):
            with self.assertRaises(ValueError, msg=repr(bad)):
                clients_mod.parse_config({"clients": {"min_version": bad}})
        # a client id key still works beside it
        d = clients_mod.parse_config({"clients": {"min_version": "1.2", "c-0a1b2c3d": {"risk": {"auto_approve_max": "none"}}}})
        self.assertEqual(d["overrides"]["c-0a1b2c3d"], {"auto_approve_max": "none"})

    def test_threshold_is_config_else_newest_known(self):
        from secret_broker import clients as clients_mod
        self.assertEqual(clientver.threshold(None), clients_mod.LATEST_CLIENT_VERSION)
        self.assertEqual(clientver.threshold("1.5"), "1.5")
        self.assertIsNone(clientver.threshold("none"))


class SendersAgree(unittest.TestCase):
    """The CLI's version (written once, in crates/asb-cli/src/broker.rs) is the broker's idea of the newest client."""

    def test_the_cli_sends_the_version_the_broker_knows(self):
        from secret_broker import clients as clients_mod
        rs = open(os.path.join(ROOT, "crates", "asb-cli", "src", "broker.rs")).read()
        v = clients_mod.LATEST_CLIENT_VERSION
        self.assertRegex(v, r"^\d+(\.\d+)*$")
        m = re.search(r'macro_rules! cli_version \{\s*\(\) => \{\s*"([^"]+)"', rs)
        self.assertIsNotNone(m)                                 # premise: the one version literal was found
        self.assertEqual(m.group(1), v, "bump LATEST_CLIENT_VERSION in secret_broker/clientver.py with the CLI")
        self.assertEqual(len(re.findall(r'"asb/\d', rs)), 0, "the User-Agent must take its version from cli_version!")
        # and what the built CLI sends parses back to exactly that version
        seen = []

        class Stub(http.server.BaseHTTPRequestHandler):
            def do_GET(self):
                seen.append(self.headers.get("User-Agent"))
                raw = json.dumps({"ok": True}).encode()
                self.send_response(200)
                self.send_header("Content-Length", str(len(raw)))
                self.end_headers()
                self.wfile.write(raw)

            def log_message(self, *a):
                pass

        srv = http.server.ThreadingHTTPServer(("127.0.0.1", 0), Stub)
        threading.Thread(target=srv.serve_forever, daemon=True).start()
        self.addCleanup(srv.server_close)
        self.addCleanup(srv.shutdown)
        from asb_cli import CLI
        home = tempfile.mkdtemp()
        self.addCleanup(shutil.rmtree, home, True)
        out = subprocess.run([CLI, "version"], capture_output=True, text=True, timeout=30,
                             env={"PATH": os.environ["PATH"], "HOME": home, "SECRET_BROKER_KEY": "k",
                                  "SECRET_BROKER_URL": f"http://127.0.0.1:{srv.server_address[1]}"})
        self.assertEqual(out.returncode, 0, out.stdout + out.stderr)
        self.assertRegex(out.stdout, rf"(?m)^asb:\s+{re.escape(v)}$", out.stdout + out.stderr)
        self.assertTrue(seen, out.stderr)                       # premise: it called the stub
        self.assertEqual({clientver.parse_user_agent(ua) for ua in seen}, {v}, seen)


if __name__ == "__main__":
    unittest.main()
