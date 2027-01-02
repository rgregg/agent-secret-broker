"""`asb ssh-agent` on the wire: the real CLI serving the ssh-agent protocol on a socket, against a real broker.

Black-box: it runs the Rust CLI as a subprocess, so it covers what a real `ssh` would see. The hint table and the
parsing are unit-tested in crates/asb-cli/src/cmd_ssh_agent.rs.
"""
import _fast  # noqa: F401
import json
import os
import re
import signal
import socket
import stat
import struct
import subprocess
import sys
import tempfile
import time
import unittest

sys.path.insert(0, os.path.dirname(__file__))
sys.path.insert(0, os.path.join(os.path.dirname(__file__), ".."))
import test_ssh as ts  # noqa: E402
import test_ssh_host as th  # noqa: E402
from secret_broker import sshkey  # noqa: E402

from asb_cli import CLI                 # the Rust asb (tests/asb_cli.py)
_s = ts._s
FAIL, SUCCESS, IDS, SIGN, SIGNED = 5, 6, 12, 14, 14


def recv_exact(sock, n):
    buf = b""
    while len(buf) < n:
        part = sock.recv(n - len(buf))
        if not part:
            raise AssertionError(f"the agent closed the connection after {len(buf)} of {n} bytes")
        buf += part
    return buf


def framed(sock, payload):
    sock.sendall(_s(payload))
    return recv_exact(sock, struct.unpack(">I", recv_exact(sock, 4))[0])


class WireBase(th.HostBase):
    decision = "approve"

    def setUp(self):
        super().setUp()
        self.dir = tempfile.mkdtemp()
        os.chmod(self.dir, 0o700)
        self.sock = os.path.join(self.dir, "agent.sock")
        self.home = tempfile.mkdtemp()
        self.env = {"PATH": os.environ["PATH"], "HOME": self.home, "SECRET_BROKER_URL": self.base,
                    "SECRET_BROKER_KEY": th.KEY}

    def start(self, *argv):
        p = subprocess.Popen([CLI, "ssh-agent", *argv], env=self.env,
                             stdout=subprocess.PIPE, stderr=subprocess.PIPE, text=True)
        self.addCleanup(lambda: p.poll() is None and p.kill())
        return p

    def wait_for(self, path):
        for _ in range(200):
            probe = socket.socket(socket.AF_UNIX)
            try:
                probe.connect(path)
                return
            except OSError:
                time.sleep(0.05)
            finally:
                probe.close()
        self.fail("agent socket never appeared")

    def connect(self):
        """Start the agent on self.sock and return a connection to it."""
        p = self.start("--socket", self.sock)
        self.wait_for(self.sock)
        self.addCleanup(lambda: p.poll() is None and (p.terminate(), p.wait(10)))
        return self.dial()

    def dial(self):
        """Another connection to the agent that connect() started."""
        c = socket.socket(socket.AF_UNIX)
        self.addCleanup(c.close)
        c.settimeout(30)
        c.connect(self.sock)
        return c

    def blob(self, c):
        ids = framed(c, bytes([11]))
        self.assertEqual(ids[0], IDS)
        self.assertEqual(struct.unpack_from(">I", ids, 1)[0], 1)
        blob, i = ts._read_string(ids, 5)
        comment, _ = ts._read_string(ids, i)
        self.assertEqual(comment, b"broker:deploy")
        return blob

    def sign_request(self, blob, data, flags=0):
        return bytes([13]) + _s(blob) + _s(data) + struct.pack(">I", flags)

    def verify(self, reply, data):
        self.assertEqual(reply[0], SIGNED)
        sigblob, _ = ts._read_string(reply, 1)
        _, i = ts._read_string(sigblob, 0)
        sig, _ = ts._read_string(sigblob, i)
        self.privkey.public_key().verify(sig, data)


class Wire(WireBase):
    def test_lists_the_brokers_key_and_signs_with_it(self):
        c = self.connect()
        blob = self.blob(c)
        self.assertEqual(blob, sshkey.public_blob(self.privkey))
        data = ts.userauth_blob()
        self.verify(framed(c, self.sign_request(blob, data)), data)

    def test_unknown_keys_and_messages_are_plain_failures(self):
        c = self.connect()
        blob = self.blob(c)
        fail = bytes([FAIL])
        self.assertEqual(framed(c, self.sign_request(b"nope", b"data")), fail)
        self.assertEqual(framed(c, bytes([99])), fail)
        self.assertEqual(framed(c, bytes([27]) + _s(b"query")), fail)             # another extension
        self.assertEqual(framed(c, bytes([13])), fail)                            # truncated sign request
        self.assertEqual(framed(c, bytes([27]) + _s(b"session-bind@openssh.com") + _s(b"short")), fail)
        data = ts.userauth_blob()
        self.verify(framed(c, self.sign_request(blob, data)), data)               # and it still works

    def test_binding_is_bounded_and_failing_binds_do_not_kill_the_connection(self):
        c = self.connect()
        host = th.Host()
        wire = host.wire(th.SID_A)
        self.assertEqual(framed(c, wire[:-1]), bytes([FAIL]))                     # missing flag byte
        self.assertEqual(framed(c, wire + b"x"), bytes([FAIL]))                   # trailing byte
        self.assertEqual(framed(c, wire[:-1] + b"\x02"), bytes([FAIL]))          # a flag that is not 0 or 1
        self.assertEqual(framed(c, wire[:30]), bytes([FAIL]))                     # cut inside a string
        self.assertEqual(framed(c, bytes([27])), bytes([FAIL]))                   # no extension name
        for _ in range(16):
            self.assertEqual(framed(c, wire), bytes([SUCCESS]))
        self.assertEqual(framed(c, wire), bytes([FAIL]))                          # the 17th is refused
        self.assertEqual(len(self.blob(c)), len(sshkey.public_blob(self.privkey)))

    def test_a_wrapped_ssh_command_gets_the_socket_and_its_claim_reaches_the_broker(self):
        host = th.Host()
        blob = sshkey.public_blob(self.privkey)
        msgs = [host.wire(th.SID_A, True).hex(), self.sign_request(blob, th.login(th.SID_A)).hex()]
        script = os.path.join(self.dir, "ssh")          # basename "ssh": the claim comes from the command line
        out = os.path.join(self.dir, "out.json")
        with open(script, "w") as f:
            f.write(f"""#!{sys.executable}
import json, os, socket, struct
c = socket.socket(socket.AF_UNIX)
c.connect(os.environ["SSH_AUTH_SOCK"])
def ex(m):
    c.sendall(struct.pack(">I", len(m)) + m)
    n = struct.unpack(">I", c.recv(4))[0]
    b = b""
    while len(b) < n:
        b += c.recv(n - len(b))
    return b
replies = [ex(bytes.fromhex(m)).hex() for m in {msgs!r}]
open({out!r}, "w").write(json.dumps({{"replies": replies, "sock": os.environ["SSH_AUTH_SOCK"]}}))
""")
        os.chmod(script, 0o755)
        p = self.start("--", script, "-p", "2200", "deploy@web.example.com", "uptime")
        self.assertEqual(p.wait(60), 0, p.stderr.read())
        with open(out) as f:
            got = json.load(f)
        self.assertEqual(bytes.fromhex(got["replies"][0]), bytes([SUCCESS]))
        self.assertEqual(bytes.fromhex(got["replies"][1])[0], SIGNED)
        ev = self.events("requested")[0]
        self.assertEqual((ev["host_fp"], ev["forwarding"], ev["claimed_dest"]),
                         (host.fp, True, "deploy@web.example.com:2200"))
        self.assertFalse(os.path.exists(os.path.dirname(got["sock"])), "the private socket directory is removed")

    def test_the_commands_exit_status_is_the_agents(self):
        p = self.start("--", "sh", "-c", "exit 7")
        self.assertEqual(p.wait(30), 7)

    def test_the_command_sees_a_private_socket(self):
        script = os.path.join(self.dir, "probe.sh")
        with open(script, "w") as f:
            f.write('#!/bin/sh\nls -ld "$(dirname "$SSH_AUTH_SOCK")" | cut -c1-10\nls -l "$SSH_AUTH_SOCK" | cut -c1-10\n')
        os.chmod(script, 0o755)
        p = self.start("--", script)
        out, err = p.communicate(timeout=30)
        self.assertEqual(p.returncode, 0, err)
        self.assertEqual(out.split(), ["drwx------", "srw-------"])

    def test_the_eval_form_prints_the_assignment_and_cleans_up_on_sigterm(self):
        p = self.start()
        line = p.stdout.readline().strip()
        self.assertTrue(line.startswith("SSH_AUTH_SOCK=") and line.endswith("; export SSH_AUTH_SOCK;"), line)
        path = line[len("SSH_AUTH_SOCK="):-len("; export SSH_AUTH_SOCK;")]
        self.wait_for(path)
        self.assertTrue(stat.S_ISSOCK(os.stat(path).st_mode))
        p.send_signal(signal.SIGTERM)
        self.assertEqual(p.wait(10), 0)
        self.assertFalse(os.path.exists(path))
        self.assertFalse(os.path.exists(os.path.dirname(path)))

    def test_usage_errors(self):
        for argv in (["--socket"], ["x"], ["--"], ["--socket", self.sock, "x"]):
            p = subprocess.run([CLI, "ssh-agent", *argv], env=self.env,
                               capture_output=True, text=True, timeout=30)
            self.assertEqual(p.returncode, 2, argv)
            self.assertIn("usage: asb ssh-agent", p.stderr)


class Hints(WireBase):
    """`asb ssh-agent hint HOST PORT FP` (ssh's KnownHostsCommand) names the server for the card: attached as
    `suggested_dest` only to a login whose verified final-hop host key equals the hint's fingerprint."""

    def hint(self, *args, sock=True):
        argv = [CLI, "ssh-agent", "hint"] + (["--socket", self.sock] if sock else []) + list(args)
        p = subprocess.run(argv, env=self.env, capture_output=True, text=True, timeout=30)
        self.assertEqual((p.returncode, p.stdout), (0, ""), p.stderr)       # never anything ssh would read
        return p

    def login_via(self, c, host, sid):
        self.assertEqual(framed(c, host.wire(sid)), bytes([SUCCESS]))
        data = th.login(sid)
        self.verify(framed(c, self.sign_request(sshkey.public_blob(self.privkey), data)), data)
        return self.events("requested")[-1]

    def test_a_hint_names_the_login_whose_host_key_it_saw(self):
        c = self.connect()
        host = th.Host()
        self.hint("nas.lan", "22", host.fp)
        self.hint("192.168.1.5", "22", host.fp)        # CheckHostIP: the address too; the name is preferred
        ev = self.login_via(c, host, th.SID_A)
        self.assertEqual((ev["host_fp"], ev["suggested_dest"]), (host.fp, "nas.lan"))

    def test_parallel_logins_keep_their_own_names(self):
        c1 = self.connect()
        c2 = socket.socket(socket.AF_UNIX)
        c2.settimeout(30)
        c2.connect(self.sock)
        self.addCleanup(c2.close)
        a, b = th.Host(), th.Host()
        self.hint("a.lan", "22", a.fp)
        self.hint("[b.lan]:2222", "2222", b.fp)
        ev_b = self.login_via(c2, b, th.SID_B)
        ev_a = self.login_via(c1, a, th.SID_A)
        self.assertEqual((ev_a["host_fp"], ev_a["suggested_dest"]), (a.fp, "a.lan"))
        self.assertEqual((ev_b["host_fp"], ev_b["suggested_dest"]), (b.fp, "b.lan:2222"))

    def test_no_hint_or_another_keys_hint_sends_nothing(self):
        c = self.connect()
        host, other = th.Host(), th.Host()
        self.hint("other.lan", "22", other.fp)
        ev = self.login_via(c, host, th.SID_A)
        self.assertIsNone(ev.get("suggested_dest"))

    def test_only_the_final_hop_gets_a_name(self):
        c = self.connect()
        jump, target = th.Host(), th.Host()
        self.hint("jump.lan", "22", jump.fp)
        self.assertEqual(framed(c, jump.wire(th.SID_A, True)), bytes([SUCCESS]))
        ev = self.login_via(c, target, th.SID_B)
        self.assertIsNone(ev.get("suggested_dest"))

    def test_bad_hints_are_ignored_and_never_fail(self):
        host = th.Host()
        c = self.connect()
        for args in (("nas lan", "22", host.fp), ("nas.lan", "0", host.fp), ("nas.lan", "x", host.fp),
                     ("nas.lan", "22", "MD5:aa"), ("nas.lan", "22"), ("n\u0430s", "22", host.fp), ()):
            self.hint(*args)
        h = socket.socket(socket.AF_UNIX)
        h.settimeout(30)
        h.connect(self.sock)
        self.addCleanup(h.close)
        self.assertEqual(framed(h, bytes([27]) + _s(b"asb-hint@agent-secret-broker") + _s(b"x")), bytes([FAIL]))
        ev = self.login_via(c, host, th.SID_A)
        self.assertIsNone(ev.get("suggested_dest"))

    def test_a_forwarded_connection_cannot_plant_a_hint(self):
        # ssh opens a forwarded agent connection with its own session bind first: a hint after a bind is refused,
        # and a hint connection cannot then carry a bind
        c = self.connect()
        jump, target = th.Host(), th.Host()
        self.assertEqual(framed(c, jump.wire(th.SID_A, True)), bytes([SUCCESS]))
        hint = (bytes([27]) + _s(b"asb-hint@agent-secret-broker") + _s(b"bank.lan") + _s(b"22")
                + _s(target.fp.encode()))
        self.assertEqual(framed(c, hint), bytes([FAIL]))
        h = socket.socket(socket.AF_UNIX)
        h.settimeout(30)
        h.connect(self.sock)
        self.addCleanup(h.close)
        self.assertEqual(framed(h, hint), bytes([SUCCESS]))                     # positive control: a fresh connection
        self.assertEqual(framed(h, target.wire(th.SID_B)), bytes([FAIL]))

    def test_no_agent_is_still_a_silent_success(self):
        self.hint("nas.lan", "22", th.Host().fp, sock=False)                 # no SSH_AUTH_SOCK
        self.env["SSH_AUTH_SOCK"] = os.path.join(self.dir, "nothing-here")
        self.hint("nas.lan", "22", th.Host().fp, sock=False)


class BindOverflow(WireBase):
    """Past 16 binds the agent says so (`bind_overflow`), and a host policy then refuses the login."""
    good = th.Host()
    ssh_hosts = {"known_hosts": [good.line("web.example.com")], "allowed_hosts": ["web.example.com"]}

    def test_sixteen_binds_sign_and_the_seventeenth_overflows_and_is_refused(self):
        blob = sshkey.public_blob(self.privkey)
        data = th.hostbound(th.SID_A, self.good)
        c = self.connect()
        for _ in range(16):
            self.assertEqual(framed(c, self.good.wire(th.SID_A)), bytes([SUCCESS]))
        self.verify(framed(c, self.sign_request(blob, data)), data)           # 16 binds: not an overflow
        self.assertEqual(self.refused(), [])
        c2 = self.dial()                                                   # a new connection: its own binds
        for _ in range(16):
            self.assertEqual(framed(c2, self.good.wire(th.SID_A)), bytes([SUCCESS]))
        self.assertEqual(framed(c2, self.good.wire(th.SID_A)), bytes([FAIL]))   # the 17th
        self.assertEqual(framed(c2, self.sign_request(blob, data)), bytes([FAIL]))
        self.assertEqual([r["reason"] for r in self.refused()], ["bind_invalid"])


class InstallConfig(WireBase):
    def fake_ssh(self, version):
        bindir = os.path.join(self.dir, "bin")
        os.makedirs(bindir, exist_ok=True)
        with open(os.path.join(bindir, "ssh"), "w") as f:
            f.write(f"#!/bin/sh\necho '{version}, OpenSSL 3.0.13 30 Jan 2024' >&2\n")
        os.chmod(os.path.join(bindir, "ssh"), 0o755)
        self.env["PATH"] = bindir + os.pathsep + os.environ["PATH"]

    def install(self, *argv):
        return subprocess.run([CLI, "ssh-agent", *argv, "--install-config"], env=self.env,
                              capture_output=True, text=True, timeout=30)

    def config(self):
        with open(os.path.join(self.home, ".ssh", "config")) as f:
            return f.read()

    def test_appends_the_hint_once(self):
        self.fake_ssh("OpenSSH_9.6p1 Ubuntu-3ubuntu13")
        os.makedirs(os.path.join(self.home, ".ssh"), mode=0o700)
        with open(os.path.join(self.home, ".ssh", "config"), "w") as f:
            f.write("Host work\n    User me")
        os.chmod(os.path.join(self.home, ".ssh", "config"), 0o644)
        p = self.install("--socket", self.sock)
        self.assertEqual(p.returncode, 0, p.stderr)
        text = self.config()
        self.assertTrue(text.startswith("Host work\n    User me\n"), text)       # kept, and the block comes last
        self.assertIn("Host *\n", text)
        self.assertIn(f"    IdentityAgent {self.sock}\n", text)
        self.assertRegex(text, r"\n    KnownHostsCommand /\S+ ssh-agent hint --socket " + re.escape(self.sock)
                         + r" %H %p %f\n$")
        self.assertEqual(stat.S_IMODE(os.stat(os.path.join(self.home, ".ssh", "config")).st_mode), 0o644)
        p = self.install("--socket", self.sock)
        self.assertEqual(p.returncode, 0)
        self.assertIn("already has the hint", p.stderr)
        self.assertEqual(self.config(), text)

    def test_a_socket_path_with_a_percent_is_refused(self):
        # review N5: ssh expands %-tokens in IdentityAgent and KnownHostsCommand, so such a path breaks every login
        self.fake_ssh("OpenSSH_9.6p1")
        p = self.install("--socket", os.path.join(self.home, "a%hb.sock"))
        self.assertEqual(p.returncode, 1, p.stderr)
        self.assertIn("cannot write", p.stderr)
        self.assertFalse(os.path.exists(os.path.join(self.home, ".ssh", "config")))

    def test_a_new_config_is_private(self):
        self.fake_ssh("OpenSSH_8.5p1")
        p = self.install()
        self.assertEqual(p.returncode, 0, p.stderr)
        self.assertNotIn("IdentityAgent", self.config())
        self.assertIn("ssh-agent hint %H %p %f\n", self.config())
        self.assertEqual(stat.S_IMODE(os.stat(os.path.join(self.home, ".ssh", "config")).st_mode), 0o600)

    def test_an_old_or_unknown_ssh_is_refused_and_nothing_changes(self):
        for version in ("OpenSSH_8.4p1", "Dropbear v2022.83"):
            self.fake_ssh(version)
            p = self.install()
            self.assertEqual(p.returncode, 1)
            self.assertIn("needs OpenSSH 8.5 or newer", p.stderr)
            self.assertFalse(os.path.exists(os.path.join(self.home, ".ssh", "config")))


class WireDenied(WireBase):
    decision = "deny"

    def test_a_denied_login_is_a_failure_the_client_sees(self):
        c = self.connect()
        blob = self.blob(c)
        self.assertEqual(framed(c, self.sign_request(blob, ts.userauth_blob())), bytes([FAIL]))



if __name__ == "__main__":
    unittest.main()
