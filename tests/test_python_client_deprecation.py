"""The Python client (client/asb) is deprecated: one notice on stderr per run, nothing else changes."""
import os
import subprocess
import sys
import unittest

CLI = os.path.join(os.path.dirname(os.path.abspath(__file__)), "..", "client", "asb")
NOTICE = "asb: this Python client is deprecated; install the Rust asb (see docs/cli.md)\n"


class Deprecation(unittest.TestCase):
    def run_cli(self, *argv):
        return subprocess.run([sys.executable, "-I", CLI, *argv], capture_output=True, text=True, timeout=60,
                              env={"PATH": os.environ["PATH"], "HOME": "/nonexistent"})

    def test_the_notice_is_printed_once_on_stderr_and_stdout_is_untouched(self):
        p = self.run_cli("help", "http")
        self.assertEqual(p.stderr.count(NOTICE), 1, p.stderr)
        self.assertNotIn("deprecated", p.stdout)

    def test_a_usage_error_still_gets_one_notice(self):
        p = self.run_cli("nonsense")
        self.assertEqual(p.stderr.count(NOTICE), 1, p.stderr)
        self.assertEqual(p.returncode, 2)

    def test_the_help_marks_the_download_lines_rust_only(self):
        out = self.run_cli("help", "http").stdout
        self.assertIn("Rust asb only", out)
        self.assertIn("-o FILE", out)


if __name__ == "__main__":
    unittest.main()
