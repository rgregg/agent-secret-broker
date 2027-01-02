"""`asb admin` against a real broker: the views, the off message and the exit codes."""
import json
import os
import subprocess
import sys
import tempfile
import unittest

sys.path.insert(0, os.path.dirname(__file__))
sys.path.insert(0, os.path.join(os.path.dirname(__file__), ".."))
import test_admin_api as ta  # noqa: E402
from asb_cli import CLI  # noqa: E402  (the Rust asb, tests/asb_cli.py)


class Cli(ta.ABase):
    binary = CLI

    def run_cli(self, *args):
        env = {"PATH": os.environ["PATH"], "HOME": tempfile.mkdtemp(), "SECRET_BROKER_URL": self.base,
               "SECRET_BROKER_KEY": self.agent_key}
        return subprocess.run([self.binary, "admin", *args], env=env, capture_output=True, text=True, timeout=60,
                              stdin=subprocess.DEVNULL)

    def test_off(self):
        p = self.run_cli()
        self.assertEqual(p.returncode, 0, p.stderr)
        self.assertIn("admin read: off", p.stdout)
        p = self.run_cli("clients")
        self.assertEqual(p.returncode, 3)
        self.assertIn("Clients page", p.stderr)

    def test_views(self):
        self.turn_on()
        self.assertIn("admin read: on", self.run_cli().stdout)
        p = self.run_cli("clients")
        self.assertEqual(p.returncode, 0, p.stderr)
        self.assertIn("test-agent (this client)\tactive", p.stdout)
        p = self.run_cli("clients", "--outdated")
        self.assertEqual(p.returncode, 1, p.stderr)
        p = self.run_cli("broker")
        self.assertEqual(p.returncode, 0, p.stderr)
        self.assertIn("backend_type: file", p.stdout)
        p = self.run_cli("credentials", "svc", "--json")
        self.assertEqual(p.returncode, 0, p.stderr)
        body = json.loads(p.stdout)
        self.assertEqual([c["name"] for c in body["credentials"]], ["svc"])
        self.assertEqual(self.run_cli("credentials", "nosuch").returncode, 1)
        self.assertEqual(self.run_cli("credentials", "no/such").returncode, 1)
        p = self.run_cli("failures", "--days", "3")
        self.assertEqual(p.returncode, 0, p.stderr)
        self.assertIn("by client:", p.stdout)
        self.assertEqual(self.run_cli("failures", "--days", "31").returncode, 2)
        self.assertEqual([r["view"] for r in self.events("admin_read")][-1], "failures")

    def test_a_sudo_helper_is_labelled_and_not_outdated(self):
        helper = self.new_client("box_sudo-access")
        old = self.new_client("old-box")
        self.raw("GET", "/v1/status", headers={"X-Client-Key": helper["secret"], "User-Agent": "asb/1.2 (+x)"})
        self.raw("GET", "/v1/status", headers={"X-Client-Key": helper["secret"], "User-Agent": "asb-root-exec/0.1.0 (+x)"})
        self.turn_on()
        p = self.run_cli("clients")
        self.assertEqual(p.returncode, 0, p.stderr)
        self.assertIn("box_sudo-access\tactive\t0.1.0 (sudo helper)\t-\t", p.stdout)
        self.assertEqual(self.run_cli("clients", "--outdated").returncode, 1)          # the helper is not outdated
        self.raw("GET", "/v1/status", headers={"X-Client-Key": old["secret"], "User-Agent": "asb/1.2 (+x)"})
        p = self.run_cli("clients", "--outdated")
        self.assertEqual(p.returncode, 0, p.stderr)
        self.assertEqual([ln.split("\t")[0] for ln in p.stdout.splitlines()], ["old-box"])


if __name__ == "__main__":
    unittest.main()
