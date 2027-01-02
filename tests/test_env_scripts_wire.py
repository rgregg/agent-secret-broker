"""Env mode: the script entries the CLI puts in its request.

Black-box: it runs the CLI as a subprocess against a stub broker and reads the request's `scripts`. The stub denies
every request, so no command here ever runs. `Parity` holds the CLI to what the Python client (client/asb, removed in
January 2027) sent for the same commands and files, recorded in tests/fixtures/cli/find_scripts.json with the test's
directory and HOME written as {DIR} and {HOME}; `Detection` states the rules themselves.
"""
import _fast  # noqa: F401
import hashlib
import json
import os
import subprocess
import sys
import tempfile
import threading
import unittest
from http.server import ThreadingHTTPServer

sys.path.insert(0, os.path.dirname(__file__))
import test_scripts as ts  # noqa: E402
from secret_broker import scripts as S  # noqa: E402

HERE = os.path.dirname(os.path.abspath(__file__))
from asb_cli import CLI                 # the Rust asb (tests/asb_cli.py)
FIXTURE = os.path.join(HERE, "fixtures", "cli", "find_scripts.json")
with open(FIXTURE) as _f:
    _EXPECTED = json.load(_f)


class Base(unittest.TestCase):
    def setUp(self):
        self.d = os.path.realpath(tempfile.mkdtemp())
        self.home = os.path.realpath(tempfile.mkdtemp())
        self.cwd = os.getcwd()
        os.chdir(self.d)
        ts.FakeBroker.seen, ts.FakeBroker.hook = [], None
        self.srv = ThreadingHTTPServer(("127.0.0.1", 0), ts.FakeBroker)
        threading.Thread(target=self.srv.serve_forever, daemon=True).start()
        self.env = dict(os.environ, SECRET_BROKER_URL=f"http://127.0.0.1:{self.srv.server_address[1]}",
                        SECRET_BROKER_KEY="k", HOME=self.home)

    def tearDown(self):
        os.chdir(self.cwd)
        self.srv.shutdown()
        self.srv.server_close()

    def write(self, name, data, mode=0o644):
        p = os.path.join(self.d, name)
        os.makedirs(os.path.dirname(p), exist_ok=True)
        with open(p, "wb") as f:
            f.write(data if isinstance(data, bytes) else data.encode())
        os.chmod(p, mode)
        return p

    def sent(self, argv, env=None):
        """The `scripts` the CLI sends for this command (None when it sends no such key). The stub denies it."""
        ts.FakeBroker.seen, ts.FakeBroker.deny = [], True
        try:
            p = subprocess.run([CLI, "svc", "--", *argv], env=env or self.env, cwd=self.d,
                               stdin=subprocess.DEVNULL, capture_output=True, text=True, timeout=60)
        finally:
            ts.FakeBroker.deny = False
        self.assertEqual(len(ts.FakeBroker.seen), 1, (argv, p.stderr))
        return ts.FakeBroker.seen[0].get("scripts")

    def found(self, argv, env=None):
        """What the CLI reports for `argv`: a list, empty when it sends no `scripts`."""
        return self.sent(argv, env) or []

    def _norm(self, value):
        text = json.dumps(value, sort_keys=True)
        return text.replace(json.dumps(self.d)[1:-1], "{DIR}").replace(json.dumps(self.home)[1:-1], "{HOME}")

    def same(self, argv, env=None):
        """The CLI sends what the Python client sent for this command at this point in this test; returns it."""
        base = f"{type(self).__name__}.{self._testMethodName} {self._norm(list(argv))}"
        self._calls = getattr(self, "_calls", {})
        self._calls[base] = self._calls.get(base, 0) + 1          # the same command again, after a change on disk
        key = f"{base} #{self._calls[base]}"
        self.assertIn(key, _EXPECTED, "no recorded answer for this call (tests/fixtures/cli/find_scripts.json)")
        rec = _EXPECTED[key]
        got = self.sent(argv, env)                       # None when no `scripts` key, as Python sent for []
        self.assertEqual(self._norm(got), json.dumps(rec or None, sort_keys=True), argv)
        return got or []


class Parity(Base):
    def test_interpreters_and_their_scripts(self):
        self.write("deploy.sh", "#!/bin/sh\necho hi\n")
        self.write("sync.py", "print(1)\n")
        for argv in (["bash", "deploy.sh"], ["sh", "deploy.sh", "arg"], ["zsh", "-e", "deploy.sh"],
                     ["bash", "-x", "-o", "pipefail", "deploy.sh"], ["/bin/bash", "deploy.sh"],
                     ["dash", "--", "deploy.sh"], ["bash", "-eu", "deploy.sh"], ["python3", "sync.py"],
                     ["python3.12", "-u", "sync.py"], ["python", "-W", "ignore", "sync.py"],
                     ["node", "-r", "dotenv/config", "sync.py"], ["ruby", "sync.py"], ["perl", "-w", "sync.py"],
                     ["php", "sync.py"], ["deno", "run", "-A", "sync.py"], ["bun", "run", "sync.py"],
                     ["bun", "sync.py"], ["awk", "-f", "sync.py", "data"], ["sed", "-f", "sync.py", "data"]):
            self.assertTrue(self.same(argv), argv)

    def test_wrappers_are_skipped(self):
        self.write("deploy.sh", "#!/bin/sh\n")
        for argv in (["env", "A=1", "B=2", "bash", "deploy.sh"], ["env", "-u", "X", "bash", "deploy.sh"],
                     ["nohup", "bash", "deploy.sh"], ["time", "bash", "deploy.sh"], ["timeout", "30", "bash", "deploy.sh"],
                     ["timeout", "-s", "KILL", "30", "bash", "deploy.sh"], ["nice", "-n", "5", "bash", "deploy.sh"],
                     ["nice", "-5", "bash", "deploy.sh"], ["stdbuf", "-oL", "bash", "deploy.sh"],
                     ["exec", "bash", "deploy.sh"], ["command", "bash", "deploy.sh"],
                     ["nohup", "nice", "-n", "5", "env", "A=1", "timeout", "9", "bash", "deploy.sh"]):
            self.assertTrue(self.same(argv), argv)

    def test_inline_code_and_shell_strings(self):
        self.write("deploy.sh", "#!/bin/sh\n", 0o755)
        self.assertTrue(self.same(["bash", "-c", "./deploy.sh"]))
        self.assertTrue(self.same(["sh", "-c", "echo a && bash deploy.sh"]))
        self.assertTrue(self.same(["sh", "-c", "LANG=C bash deploy.sh"]))
        for argv in (["python3", "-c", "import x"], ["python3", "-m", "mod", "deploy.sh"], ["node", "-e", "1"],
                     ["ruby", "-e", "1"], ["perl", "-e", "1"], ["perl", "-ne", "print"], ["php", "-r", "1;"],
                     ["awk", "{print}", "deploy.sh"], ["sed", "s/a/b/", "deploy.sh"], ["sed", "-n", "p"]):
            self.assertEqual(self.same(argv), [], argv)

    def test_scripts_run_directly(self):
        p = self.write("run.sh", "#!/bin/bash\necho\n", 0o755)
        q = self.write("noshebang", "echo hi\n", 0o755)
        self.assertEqual([e["path"] for e in self.same(["./run.sh"])], [p])
        self.assertEqual([e["path"] for e in self.same([p])], [p])
        self.assertEqual([e["path"] for e in self.same(["./noshebang"])], [q])
        self.assertEqual(self.same(["./nothere"]), [])
        self.assertEqual(self.same(["nohup", "./run.sh", "--flag"])[0]["path"], p)

    def test_a_bare_name_on_path_needs_a_shebang(self):
        bindir = os.path.join(self.d, "bin")
        self.write("bin/tool.sh", "#!/bin/sh\necho\n", 0o755)
        self.write("bin/plain", "just text\n", 0o755)
        env = {**self.env, "PATH": bindir + os.pathsep + os.environ["PATH"]}
        self.assertEqual(self.same(["tool.sh"], env)[0]["path"], os.path.join(bindir, "tool.sh"))
        self.assertEqual(self.same(["plain"], env), [])
        self.assertEqual(self.same(["ls", "-l"], env), [])

    def test_unreadable_and_odd_files(self):
        self.write("blob.py", b"\x00\x01\x02binary")
        self.assertEqual(self.same(["python3", "blob.py"])[0]["unreadable"], "binary")
        self.assertEqual(self.same(["bash", "gone.sh"])[0]["unreadable"], "missing")
        self.assertEqual(self.same(["./blob.py"]), [])
        os.mkdir("adir")
        self.assertEqual(self.same(["bash", "adir"]), [])
        if os.getuid() != 0:
            self.write("secret.sh", "x", 0o000)
            self.assertEqual(self.same(["bash", "secret.sh"])[0]["unreadable"], "permission")
        with open("sparse.sh", "wb") as f:
            f.truncate(65 * 1024 * 1024)
        self.assertEqual(self.same(["bash", "sparse.sh"])[0]["unreadable"], "too_large")

    def test_refused_places_are_not_read(self):
        for sub in (".ssh", "tokens", ".config/secret-broker"):
            self.write(os.path.join(self.home, sub, "x.sh"), "TOPSECRET\n")
            for argv in (["bash", os.path.join(self.home, sub, "x.sh")], ["bash", f"~/{sub}/x.sh"]):
                e = self.same(argv)
                self.assertEqual(e[0]["unreadable"], "refused", argv)
                self.assertNotIn("TOPSECRET", json.dumps(e))
        for argv in (["bash", "/proc/version"], ["bash", "/sys/kernel/x"], ["bash", "/dev/zero"]):
            self.assertEqual(self.same(argv)[0]["unreadable"], "refused", argv)

    def test_symlinks_are_resolved_once_and_the_target_decides_refusal(self):
        real = self.write("real.sh", "#!/bin/sh\necho\n")
        os.symlink(real, "link.sh")
        e = self.same(["bash", "link.sh"])
        self.assertEqual((e[0]["path"], e[0]["given"]), (real, os.path.join(self.d, "link.sh")))
        key = self.write(os.path.join(self.home, ".ssh", "id"), "PRIVATE")
        os.symlink(key, "innocent.sh")
        e = self.same(["bash", "innocent.sh"])
        self.assertEqual(e[0]["unreadable"], "refused")
        self.assertNotIn("PRIVATE", json.dumps(e))
        os.symlink("loop2", "loop1")
        os.symlink("loop1", "loop2")
        self.same(["bash", "loop1"])

    def test_sizes_text_and_hash(self):
        body = ("echo line\n" * 5000).encode()
        self.write("big.sh", body)
        e = self.same(["bash", "big.sh"])[0]
        self.assertEqual((e["truncated"], e["size"], e["sha256"]), (True, len(body), hashlib.sha256(body).hexdigest()))
        huge = ("# pad\n" * 60000).encode()
        self.write("huge.sh", huge)
        self.assertEqual(self.same(["bash", "huge.sh"])[0]["sha256"], hashlib.sha256(huge).hexdigest())
        self.write("small.sh", "echo\n")
        self.assertFalse(self.same(["bash", "small.sh"])[0]["truncated"])
        self.write("u.sh", ("é" * 20000).encode())
        self.assertNotIn("�", self.same(["bash", "u.sh"])[0]["text"])
        self.write("bad.sh", b"echo \xff\xfe ok\n")
        self.assertIn("text", self.same(["bash", "bad.sh"])[0])
        for bad in (25, 30, 31, 35):                      # the share of undecodable bytes that makes a file "binary"
            self.write(f"mix{bad}.sh", b"\xff" * bad + b"a" * (100 - bad))
            self.same(["bash", f"mix{bad}.sh"])
        self.assertIn("text", self.same(["bash", "mix30.sh"])[0])
        self.assertEqual(self.same(["bash", "mix31.sh"])[0].get("unreadable"), "binary")
        self.write("fffd.sh", "echo � ok\n".encode())
        self.assertIn("�", self.same(["bash", "fffd.sh"])[0]["text"])
        self.write("cut.sh", b"a" * (32 * 1024 - 1) + "é".encode())     # a character cut by the limit
        self.same(["bash", "cut.sh"])

    def test_stdin_markers(self):
        self.write("x.sh", "echo\n")
        for argv in (["bash", "-s"], ["sh", "-s", "arg"], ["python3", "-"], ["bash", "-"], ["bash"], ["python3"],
                     ["sh", "/dev/stdin"], ["bash", "-s", "--", "x"], ["nohup", "bash", "-s"]):
            self.assertEqual(self.same(argv), [{"stdin": True}], argv)

    def test_three_files_at_most_and_no_repeats(self):
        for n in "abcde":
            self.write(f"{n}.awk", "{print}\n")
        argv = ["awk"]
        for n in "abcde":
            argv += ["-f", f"{n}.awk"]
        self.assertEqual(len(self.same(argv)), 3)
        self.assertEqual(len(self.same(["awk", "-f", "a.awk", "-f", "a.awk"])), 1)

    def test_odd_characters_in_a_path_are_replaced(self):
        self.write("we\x1bird‮.sh", "echo\n")
        e = self.same(["bash", "we\x1bird‮.sh"])
        self.assertNotRegex(e[0]["path"], "[\x00-\x1f‮]")

    def test_relative_and_dotted_paths(self):
        self.write("sub/run.sh", b"#!/bin/sh\necho hi\n")
        os.symlink(os.path.join(self.d, "sub", "run.sh"), os.path.join(self.d, "link.sh"))
        for argv in (["bash", "sub/run.sh"], ["./sub/run.sh"], ["bash", "link.sh"], ["bash", "./sub/../sub/run.sh"],
                     ["env", "-i", "bash", "sub/run.sh"], ["env", "LANG=C", "bash", os.path.join(self.d, "link.sh")],
                     ["nohup", "bash", "link.sh"]):
            self.assertTrue(self.same(argv), argv)

    def test_the_request_also_carries_the_directory(self):
        self.same(["echo", "hi"])
        self.assertEqual(ts.FakeBroker.seen[0]["cwd"], self.d)
        self.assertEqual(ts.FakeBroker.seen[0]["argv"], ["echo", "hi"])
        self.assertEqual(ts.FakeBroker.seen[0]["mode"], "env")


class Detection(Base):
    """The detection rules, stated: what the CLI reports for each kind of command (these ran against the Python
    client's `find_scripts` until it was removed)."""

    def paths(self, argv, env=None):
        return [e.get("path") or "stdin" for e in self.found(argv, env)]

    def test_interpreter_and_script(self):
        p = self.write("deploy.sh", "#!/bin/sh\necho hi\n")
        self.write("sync.py", "print(1)\n")
        for argv in (["bash", "deploy.sh"], ["sh", "deploy.sh", "arg"], ["zsh", "-e", "deploy.sh"],
                     ["bash", "-x", "-o", "pipefail", "deploy.sh"], ["/bin/bash", "deploy.sh"],
                     ["dash", "--", "deploy.sh"], ["bash", "-eu", "deploy.sh"]):
            self.assertEqual(self.paths(argv), [p], argv)
        sp = os.path.join(self.d, "sync.py")
        for argv in (["python3", "sync.py"], ["python3.12", "-u", "sync.py"], ["python", "-W", "ignore", "sync.py"],
                     ["node", "-r", "dotenv/config", "sync.py"], ["ruby", "sync.py"], ["perl", "-w", "sync.py"],
                     ["php", "sync.py"], ["deno", "run", "-A", "sync.py"], ["bun", "run", "sync.py"],
                     ["bun", "sync.py"], ["awk", "-f", "sync.py", "data"], ["sed", "-f", "sync.py", "data"]):
            self.assertEqual(self.paths(argv), [sp], argv)

    def test_wrappers_are_skipped(self):
        p = self.write("deploy.sh", "#!/bin/sh\n")
        for argv in (["env", "A=1", "B=2", "bash", "deploy.sh"], ["env", "-u", "X", "bash", "deploy.sh"],
                     ["sudo", "-u", "root", "bash", "deploy.sh"], ["nohup", "bash", "deploy.sh"],
                     ["time", "bash", "deploy.sh"], ["timeout", "30", "bash", "deploy.sh"],
                     ["timeout", "-s", "KILL", "30", "bash", "deploy.sh"],
                     ["nice", "-n", "5", "bash", "deploy.sh"], ["nice", "-5", "bash", "deploy.sh"],
                     ["stdbuf", "-oL", "bash", "deploy.sh"], ["exec", "bash", "deploy.sh"],
                     ["command", "bash", "deploy.sh"],
                     ["nohup", "nice", "-n", "5", "env", "A=1", "timeout", "9", "bash", "deploy.sh"]):
            self.assertEqual(self.paths(argv), [p], argv)

    def test_inline_code_reads_no_file(self):
        self.write("deploy.sh", "#!/bin/sh\n")
        self.assertEqual(self.paths(["bash", "-c", "./deploy.sh"]), [os.path.join(self.d, "deploy.sh")])  # a shell string
        for argv in (["python3", "-c", "import x"],
                     ["python3", "-m", "http.server"], ["python3", "-m", "mod", "deploy.sh"],
                     ["node", "-e", "1"], ["node", "--eval", "1"], ["ruby", "-e", "1"], ["perl", "-e", "1"],
                     ["perl", "-ne", "print"], ["php", "-r", "1;"], ["deno", "eval", "1"],
                     ["awk", "{print}", "deploy.sh"], ["sed", "s/a/b/", "deploy.sh"], ["sed", "-n", "p"]):
            self.assertEqual(self.paths(argv), [], argv)

    def test_executable_script_itself(self):
        p = self.write("run.sh", "#!/bin/bash\necho\n", 0o755)
        q = self.write("noshebang", "echo hi\n", 0o755)
        self.assertEqual(self.paths(["./run.sh"]), [p])
        self.assertEqual(self.paths(["sudo", "./run.sh", "--flag"]), [p])
        self.assertEqual(self.paths([p]), [p])
        self.assertEqual(self.paths(["./noshebang"]), [q])           # with or without a shebang
        self.assertEqual(self.paths(["./nothere"]), [])              # not found, and not an interpreter

    def test_path_lookup_needs_a_shebang(self):
        bindir = os.path.join(self.d, "bin")
        self.write("bin/tool.sh", "#!/bin/sh\necho\n", 0o755)
        self.write("bin/plain", "just text\n", 0o755)
        env = {**self.env, "PATH": bindir}
        self.assertEqual(self.paths(["tool.sh"], env), [os.path.join(bindir, "tool.sh")])
        self.assertEqual(self.paths(["plain"], env), [])
        self.assertEqual(self.paths(["ls", "-l"]), [])               # a compiled program: nothing

    def test_binary_missing_permission(self):
        self.write("blob.py", b"\x00\x01\x02binary")
        self.assertEqual(self.found(["python3", "blob.py"]),
                         [{"path": os.path.join(self.d, "blob.py"), "unreadable": "binary"}])
        self.assertEqual(self.found(["bash", "gone.sh"]),
                         [{"path": os.path.join(self.d, "gone.sh"), "unreadable": "missing"}])
        self.assertEqual(self.found(["./blob.py"]), [])              # not executable text; not reported
        if os.getuid() != 0:
            p = self.write("secret.sh", "x", 0o000)
            self.assertEqual(self.found(["bash", "secret.sh"]), [{"path": p, "unreadable": "permission"}])
        os.mkdir("adir")
        self.assertEqual(self.found(["bash", "adir"]), [])

    def test_refused_paths(self):
        for sub in (".ssh", "tokens", ".config/secret-broker"):
            self.write(os.path.join(self.home, sub, "x.sh"), "TOPSECRET\n")
        for sub in (".ssh", "tokens", ".config/secret-broker"):
            for argv in (["bash", os.path.join(self.home, sub, "x.sh")], ["bash", f"~/{sub}/x.sh"]):
                e = self.found(argv)
                self.assertEqual(len(e), 1)
                self.assertEqual(e[0]["unreadable"], "refused", argv)
                self.assertNotIn("TOPSECRET", json.dumps(e))
        for argv in (["bash", "/proc/self/environ"], ["bash", "/sys/kernel/x"], ["bash", "/dev/zero"]):
            self.assertEqual(self.found(argv)[0]["unreadable"], "refused", argv)

    def test_symlink_is_resolved_once_and_refusal_checks_the_target(self):
        real = self.write("real.sh", "#!/bin/sh\necho\n")
        os.symlink(real, "link.sh")
        self.assertEqual(self.found(["bash", "link.sh"])[0]["path"], real)      # the resolved path is recorded
        key = self.write(os.path.join(self.home, ".ssh", "id"), "PRIVATE")
        os.symlink(key, "innocent.sh")
        e = self.found(["bash", "innocent.sh"])
        self.assertEqual(e[0]["unreadable"], "refused")
        self.assertNotIn("PRIVATE", json.dumps(e))

    def test_size_caps_and_hash_of_whole_file(self):
        body = ("echo line\n" * 5000).encode()                       # 50 KB
        self.write("big.sh", body)
        e = self.found(["bash", "big.sh"])[0]
        self.assertTrue(e["truncated"])
        self.assertLessEqual(len(e["text"].encode()), 32 * 1024)
        self.assertEqual(e["size"], len(body))
        self.assertEqual(e["sha256"], hashlib.sha256(body).hexdigest())
        huge = ("# pad\n" * 60000).encode()                          # 360 KB: head only
        self.write("huge.sh", huge)
        e = self.found(["bash", "huge.sh"])[0]
        self.assertTrue(e["truncated"])
        self.assertEqual(e["sha256"], hashlib.sha256(huge).hexdigest())
        self.assertLessEqual(len(e["text"].encode()), 32 * 1024)
        self.write("small.sh", "echo\n")
        self.assertFalse(self.found(["bash", "small.sh"])[0]["truncated"])
        with open("sparse.sh", "wb") as f:                           # over the 64 MiB hashing limit
            f.truncate(64 * 1024 * 1024 + 1)
        self.assertEqual(self.found(["bash", "sparse.sh"])[0]["unreadable"], "too_large")

    def test_utf8_cut_and_replacement(self):
        self.write("u.sh", ("\u00e9" * 20000).encode())              # 40 KB of 2-byte characters
        text = self.found(["bash", "u.sh"])[0]["text"]
        self.assertIn("\u00e9", text)
        self.assertNotIn("\ufffd", text)
        self.write("bad.sh", b"echo \xff\xfe ok\n")                  # a stray byte is still text
        self.assertIn("text", self.found(["bash", "bad.sh"])[0])

    def test_stdin_markers(self):
        self.write("x.sh", "echo\n")
        for argv in (["bash", "-s"], ["sh", "-s", "arg"], ["python3", "-"], ["bash", "-"], ["bash"],
                     ["python3"], ["sh", "/dev/stdin"], ["bash", "-s", "--", "x"], ["sudo", "bash", "-s"]):
            self.assertEqual(self.found(argv), [{"stdin": True}], argv)

    def test_three_file_cap_and_dedupe(self):
        for n in "abcde":
            self.write(f"{n}.awk", "{print}\n")
        argv = ["awk"]
        for n in "abcde":
            argv += ["-f", f"{n}.awk"]
        self.assertEqual(len(self.found(argv)), 3)
        self.assertEqual(len(self.found(["awk", "-f", "a.awk", "-f", "a.awk"])), 1)

    def test_control_chars_in_path_are_sanitized(self):
        self.write("we\x1bird\u202e.sh", "echo\n")
        e = self.found(["bash", "we\x1bird\u202e.sh"])[0]
        self.assertNotRegex(e["path"], "[\x00-\x1f\u202e]")
        S.validate([e])                                              # and the broker accepts it


class HonestClientStaysVisible(Base):
    """What an honest client reports always satisfies the broker's own check (`script_not_visible`)."""

    def test_entry_from_client_matches_broker(self):
        self.write("sub/run.sh", b"#!/bin/sh\necho hi\n")
        os.symlink(os.path.join(self.d, "sub", "run.sh"), os.path.join(self.d, "link.sh"))
        for argv in (["bash", "sub/run.sh"], ["./sub/run.sh"], ["bash", "link.sh"], ["bash", "./sub/../sub/run.sh"],
                     ["env", "-i", "bash", "sub/run.sh"], ["env", "LANG=C", "bash", os.path.join(self.d, "link.sh")],
                     ["sh", "-c", "echo a && bash sub/run.sh"], ["sh", "-c", "LANG=C bash sub/run.sh"],
                     ["sudo", "-u", "app", "timeout", "30", "bash", "sub/run.sh"],
                     ["nohup", "bash", "link.sh"]):
            entries = self.found(argv)
            self.assertTrue(entries, argv)
            self.assertFalse(S.script_not_visible(argv, S.validate(entries), self.d), argv)
            self.assertFalse(S.script_not_visible(argv, S.validate(entries)), argv)
            # an entry for a different file does not satisfy it
            other = [{**entries[0], "path": "/elsewhere/run.sh", **({"given": "/elsewhere/l.sh"} if "given" in entries[0] else {})}]
            self.assertTrue(S.script_not_visible(argv, S.validate(other), self.d), argv)


class Running(Base):
    """What happens after the human approves."""

    def run_cli(self, *argv):
        return subprocess.run([CLI, "svc", "--", *argv], env=self.env, cwd=self.d,
                              stdin=subprocess.DEVNULL, capture_output=True, text=True, timeout=60)

    def test_the_values_are_masked_in_both_streams_and_the_exit_code_passes_through(self):
        p = self.run_cli("sh", "-c", 'echo "out=$SVC_TOKEN"; echo "err=$SVC_TOKEN" >&2; exit 3')
        self.assertEqual((p.returncode, p.stdout), (3, "out=***\n"))
        self.assertTrue(p.stderr.endswith("err=***\n"), p.stderr)

    def test_short_values_are_not_masked(self):
        ts.FakeBroker.do_GET = lambda self_: self_._send(200, {"status": "approved", "env": {"SVC_TOKEN": "abc12"}})
        self.addCleanup(lambda: setattr(ts.FakeBroker, "do_GET", _orig_get))
        self.assertEqual(self.run_cli("sh", "-c", 'echo "$SVC_TOKEN"').stdout, "abc12\n")

    def test_the_command_gets_the_rest_of_the_environment_too(self):
        p = self.run_cli("sh", "-c", 'echo "$HOME"')
        self.assertEqual(p.stdout, self.home + "\n")

    def test_a_signal_death_is_a_shell_style_status(self):
        self.assertEqual(self.run_cli("sh", "-c", "kill -9 $$").returncode, 247)

    def test_usage_errors(self):
        for argv in (["--", "ls"], ["a,b"], ["svc", "--"]):
            p = subprocess.run([CLI, *argv], env=self.env, capture_output=True, text=True,
                               timeout=30, stdin=subprocess.DEVNULL)
            self.assertEqual(p.returncode, 2, argv)
        p = subprocess.run([CLI, "-x", "--", "ls"], env=self.env, capture_output=True, text=True,
                           timeout=30, stdin=subprocess.DEVNULL)
        self.assertEqual(p.returncode, 2)
        self.assertIn("looks like a flag", p.stderr)


_orig_get = ts.FakeBroker.do_GET

if __name__ == "__main__":
    unittest.main()
