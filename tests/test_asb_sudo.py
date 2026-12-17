"""`asb sudo -- command`: the client hands the command to the root helper through the one sudoers rule.

Black-box: it runs the CLI as a subprocess with a fake `sudo` on PATH, so the same tests check the Python client and,
through tools/run_tests_against_rust_cli.py, the Rust one. The helper (crates/asb-root-exec) asks the broker itself;
the client never requests a credential and no password exists: these runs have no broker config at all.
"""
import http.server
import json
import os
import subprocess
import sys
import tempfile
import threading
import unittest

CLI = os.path.join(os.path.dirname(os.path.abspath(__file__)), "..", "client", "asb")


class AsbSudo(unittest.TestCase):
    def setUp(self):
        self.bin = tempfile.mkdtemp()
        self.home = tempfile.mkdtemp()           # an empty HOME: no client.json, so no broker config
        self.log = os.path.join(self.bin, "args.txt")
        self.fake_sudo("exit 0")

    def fake_sudo(self, body):
        """A sudo that records its arguments (one per line) and then runs `body`."""
        path = os.path.join(self.bin, "sudo")
        with open(path, "w") as f:
            f.write(f'#!/bin/sh\nprintf "%s\\n" "$@" > {self.log}\n{body}\n')
        os.chmod(path, 0o755)

    def sudo_args(self):
        with open(self.log) as f:
            return f.read().split("\n")[:-1]

    def asb(self, *argv, path=None, extra_env=None):
        env = {"PATH": path if path is not None else self.bin + os.pathsep + os.environ["PATH"], "HOME": self.home,
               **(extra_env or {})}
        p = subprocess.run([sys.executable, "-I", CLI, *argv], env=env, capture_output=True, text=True, timeout=60)
        # the Python client's one-line deprecation notice (stderr) is not part of what these tests pin
        p.stderr = "".join(l for l in p.stderr.splitlines(True) if not l.startswith("asb: this Python client is deprecated"))
        return p

    def test_it_calls_the_root_helper_through_sudo_n(self):
        p = self.asb("sudo", "--", "/usr/bin/systemctl", "restart", "nginx")
        self.assertEqual(p.returncode, 0, p.stderr)
        self.assertEqual(self.sudo_args(), ["-n", "/usr/local/sbin/asb-root-exec", "--",
                                            "/usr/bin/systemctl", "restart", "nginx"])

    def test_the_commands_exit_code_passes_through(self):
        self.fake_sudo("exit 7")
        self.assertEqual(self.asb("sudo", "--", "/usr/bin/true").returncode, 7)

    def test_the_commands_output_passes_through_untouched(self):
        self.fake_sudo('echo "out line"; echo "err line" >&2')
        p = self.asb("sudo", "--", "/usr/bin/true")
        self.assertEqual((p.stdout, p.stderr), ("out line\n", "err line\n"))

    def test_the_helper_path_can_be_overridden_but_only_the_installed_one_is_in_sudoers(self):
        self.asb("sudo", "--", "/usr/bin/true", extra_env={"ASB_ROOT_EXEC": "/opt/asb/asb-root-exec"})
        self.assertEqual(self.sudo_args()[:3], ["-n", "/opt/asb/asb-root-exec", "--"])

    def test_a_help_flag_after_the_dashes_belongs_to_the_command(self):
        p = self.asb("sudo", "--", "/usr/bin/ls", "--help")
        self.assertEqual(p.returncode, 0, p.stderr)
        self.assertEqual(self.sudo_args()[-2:], ["/usr/bin/ls", "--help"])
        self.assertNotIn("usage: asb sudo", p.stdout)

    def test_a_help_flag_before_the_dashes_is_ours(self):
        p = self.asb("sudo", "--help")
        self.assertEqual(p.returncode, 0)
        self.assertIn("usage: asb sudo -- command", p.stdout)
        self.assertFalse(os.path.exists(self.log))

    def test_usage_errors_exit_2_and_run_nothing(self):
        for argv in ([], ["--"], ["somecommand"], ["-x", "ls"], ["NAME", "--", "ls"]):
            p = self.asb("sudo", *argv)
            self.assertEqual(p.returncode, 2, argv)
            self.assertIn("usage: asb sudo", p.stderr, argv)
        self.assertFalse(os.path.exists(self.log))

    def test_no_sudo_on_the_machine_is_a_clear_error(self):
        p = self.asb("sudo", "--", "/usr/bin/true", path=tempfile.mkdtemp())
        self.assertEqual(p.returncode, 2)
        self.assertIn("sudo is not installed", p.stderr)

    def test_help_describes_only_the_helper_form(self):
        text = self.asb("help", "sudo").stdout
        self.assertNotIn("NAME", text)
        self.assertIn("allow-list", text)


TICKET = "tkt_0123456789abcdefghijKL"


class StubBroker:
    """Answers POST /v1/sudo/ticket with (code, body) and records each call's path and key."""

    def __init__(self, code=200, body=None):
        self.calls = []
        stub = self

        class H(http.server.BaseHTTPRequestHandler):
            def do_POST(self):
                n = int(self.headers.get("Content-Length") or 0)
                self.rfile.read(n)
                stub.calls.append((self.path, self.headers.get("X-Client-Key")))
                out = json.dumps(body if body is not None else {"ticket": TICKET, "expires_in": 600}).encode()
                self.send_response(code)
                self.send_header("Content-Type", "application/json")
                self.send_header("Content-Length", str(len(out)))
                self.end_headers()
                self.wfile.write(out)

            def log_message(self, *a):
                pass

        self.server = http.server.ThreadingHTTPServer(("127.0.0.1", 0), H)
        threading.Thread(target=self.server.serve_forever, daemon=True).start()
        self.url = f"http://127.0.0.1:{self.server.server_address[1]}"

    def close(self):
        self.server.shutdown()
        self.server.server_close()


class AsbSudoTicket(AsbSudo):
    """With a helper that takes tickets, `asb sudo` gets one with the agent's own key and passes it on, so the agent
    can follow the helper's request in `asb audit`. Best effort: no ticket never stops the command."""

    def setUp(self):
        super().setUp()
        self.helper = os.path.join(self.bin, "asb-root-exec")
        self.fake_helper('echo "asb-root-exec 1.3.0 (tickets)"')

    def fake_helper(self, version_body):
        with open(self.helper, "w") as f:
            f.write(f'#!/bin/sh\nif [ "$1" = "--version" ]; then {version_body}; exit 0; fi\nexit 2\n')
        os.chmod(self.helper, 0o755)

    def run_with(self, broker, *cmd):
        env = {"ASB_ROOT_EXEC": self.helper}
        if broker is not None:
            env.update(SECRET_BROKER_URL=broker.url, SECRET_BROKER_KEY="agent-key")
        return self.asb("sudo", "--", *(cmd or ("/usr/bin/id",)), extra_env=env)

    def test_the_ticket_from_the_agents_own_key_goes_to_the_helper(self):
        b = StubBroker()
        self.addCleanup(b.close)
        p = self.run_with(b)
        self.assertEqual(p.returncode, 0, p.stderr)
        self.assertEqual(b.calls, [("/v1/sudo/ticket", "agent-key")])
        self.assertEqual(self.sudo_args(), ["-n", self.helper, "--ticket", TICKET, "--", "/usr/bin/id"])
        self.assertEqual(p.stderr, "")

    def test_an_older_helper_gets_no_ticket_and_the_broker_is_not_asked(self):
        self.fake_helper("exit 2")
        b = StubBroker()
        self.addCleanup(b.close)
        p = self.run_with(b)
        self.assertEqual(p.returncode, 0, p.stderr)
        self.assertEqual(b.calls, [])
        self.assertEqual(self.sudo_args(), ["-n", self.helper, "--", "/usr/bin/id"])

    def test_a_refused_ticket_is_a_note_and_the_command_still_goes_to_the_human(self):
        b = StubBroker(403, {"error": "sudo requests are disabled"})
        self.addCleanup(b.close)
        p = self.run_with(b)
        self.assertEqual(p.returncode, 0, p.stderr)
        self.assertEqual(self.sudo_args(), ["-n", self.helper, "--", "/usr/bin/id"])
        self.assertIn("will not show in `asb audit` (sudo requests are disabled)", p.stderr)

    def test_a_malformed_ticket_is_not_passed_on(self):
        b = StubBroker(200, {"ticket": "--evil", "expires_in": 600})
        self.addCleanup(b.close)
        self.run_with(b)
        self.assertEqual(self.sudo_args(), ["-n", self.helper, "--", "/usr/bin/id"])

    def test_no_broker_config_means_no_ticket_and_no_noise(self):
        p = self.run_with(None)
        self.assertEqual(p.returncode, 0, p.stderr)
        self.assertEqual(self.sudo_args(), ["-n", self.helper, "--", "/usr/bin/id"])
        self.assertEqual(p.stderr, "")


class AsbSudoMissingHelper(unittest.TestCase):
    def test_a_missing_helper_says_to_ask_the_human_not_for_a_password(self):
        t = AsbSudo("test_it_calls_the_root_helper_through_sudo_n")
        t.setUp()
        t.fake_sudo('echo "sudo: a password is required" >&2; exit 1')
        p = t.asb("sudo", "--", "/usr/bin/id", extra_env={"ASB_ROOT_EXEC": "/nonexistent/asb-root-exec"})
        self.assertEqual(p.returncode, 1)
        self.assertIn("root helper is not installed", p.stderr)
        self.assertIn("Do not ask for a sudo password", p.stderr)


if __name__ == "__main__":
    unittest.main()
