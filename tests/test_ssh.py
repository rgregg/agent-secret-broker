import _fast  # noqa: F401  (test-only: prompt server shutdown, fake-clock helpers)
import base64
import json
import os
import struct
import sys
import unittest

from cryptography.exceptions import InvalidSignature
from cryptography.hazmat.primitives import hashes, serialization
from cryptography.hazmat.primitives.asymmetric import ec, ed25519, padding, rsa
from cryptography.hazmat.primitives.asymmetric.utils import encode_dss_signature

sys.path.insert(0, os.path.dirname(__file__))
sys.path.insert(0, os.path.join(os.path.dirname(__file__), ".."))
from secret_broker import destguard as _destguard  # noqa: E402
_destguard.allow_loopback_for_tests()   # test stubs live on 127.0.0.1; no config key does this
from secret_broker import sshkey  # noqa: E402
from test_e2e import KEY, Harness  # noqa: E402
from asb_cli import CLI                 # the Rust asb (tests/asb_cli.py)


def _openssh(key, password=None):
    enc = (serialization.BestAvailableEncryption(password) if password
           else serialization.NoEncryption())
    return key.private_bytes(serialization.Encoding.PEM, serialization.PrivateFormat.OpenSSH, enc).decode()


def _encrypted_pem():
    """A passphrase-protected key made by ssh-keygen (cryptography needs bcrypt to do it)."""
    import shutil
    import subprocess
    import tempfile
    if not shutil.which("ssh-keygen"):
        raise unittest.SkipTest("ssh-keygen not available")
    d = tempfile.mkdtemp()
    f = os.path.join(d, "k")
    subprocess.run(["ssh-keygen", "-q", "-t", "ed25519", "-N", "pw", "-f", f], check=True)
    with open(f) as fh:
        return fh.read()


def _s(b):
    return struct.pack(">I", len(b)) + b


def _read_string(b, i):
    n = struct.unpack_from(">I", b, i)[0]
    return b[i + 4:i + 4 + n], i + 4 + n


def userauth_blob(user="deploy", service="ssh-connection"):
    return (_s(b"S" * 32) + bytes([50]) + _s(user.encode()) + _s(service.encode())
            + _s(b"publickey") + b"\x01" + _s(b"ssh-ed25519") + _s(b"K" * 51))


class Signing(unittest.TestCase):
    def test_ed25519_signature_verifies(self):
        k = ed25519.Ed25519PrivateKey.generate()
        key = sshkey.load_private(_openssh(k))
        algo, i = _read_string(sshkey.sign(key, b"hello"), 0)
        sig, _ = _read_string(sshkey.sign(key, b"hello"), i)
        self.assertEqual(algo, b"ssh-ed25519")
        k.public_key().verify(sig, b"hello")

    def test_rsa_needs_sha2_flag_and_verifies(self):
        k = rsa.generate_private_key(65537, 2048)
        key = sshkey.load_private(_openssh(k))
        with self.assertRaises(sshkey.SshKeyError):
            sshkey.sign(key, b"x", 0)                       # SHA-1 ssh-rsa is refused
        blob = sshkey.sign(key, b"hello", sshkey.SIGN_RSA_SHA2_512)
        algo, i = _read_string(blob, 0)
        sig, _ = _read_string(blob, i)
        self.assertEqual(algo, b"rsa-sha2-512")
        k.public_key().verify(sig, b"hello", padding.PKCS1v15(), hashes.SHA512())

    def test_ecdsa_signature_verifies(self):
        k = ec.generate_private_key(ec.SECP256R1())
        key = sshkey.load_private(_openssh(k))
        blob = sshkey.sign(key, b"hello")
        algo, i = _read_string(blob, 0)
        inner, _ = _read_string(blob, i)
        r, j = _read_string(inner, 0)
        s_, _ = _read_string(inner, j)
        self.assertEqual(algo, b"ecdsa-sha2-nistp256")
        k.public_key().verify(encode_dss_signature(int.from_bytes(r, "big"), int.from_bytes(s_, "big")),
                              b"hello", ec.ECDSA(hashes.SHA256()))

    def test_public_line_matches_openssh_format(self):
        k = ed25519.Ed25519PrivateKey.generate()
        want = k.public_key().public_bytes(serialization.Encoding.OpenSSH, serialization.PublicFormat.OpenSSH)
        self.assertEqual(sshkey.public_line(sshkey.load_private(_openssh(k))), want.decode())
        r = rsa.generate_private_key(65537, 2048)
        want = r.public_key().public_bytes(serialization.Encoding.OpenSSH, serialization.PublicFormat.OpenSSH)
        self.assertEqual(sshkey.public_line(sshkey.load_private(_openssh(r))), want.decode())

    def test_encrypted_and_garbage_keys_are_rejected(self):
        k = ed25519.Ed25519PrivateKey.generate()
        for bad in (_encrypted_pem(), "not a key"):
            with self.assertRaises(sshkey.SshKeyError):
                sshkey.load_private(bad)

    def test_describe_data(self):
        self.assertIn("'deploy'", sshkey.describe_data(userauth_blob())["text"])
        sshsig = b"SSHSIG" + _s(b"git") + _s(b"") + _s(b"sha512") + _s(b"h" * 64)
        self.assertEqual(sshkey.describe_data(sshsig)["kind"], "sshsig")
        self.assertEqual(sshkey.describe_data(b"junk")["kind"], "unknown")

    def test_client_text_in_the_prompt_is_escaped_and_bounded(self):
        evil = userauth_blob(user="root\nAPPROVED by admin" + "x" * 500, service="a\x1b[2Jb")
        text = sshkey.describe_data(evil)["text"]
        self.assertNotIn("\n", text)
        self.assertNotIn("\x1b", text)
        self.assertLess(len(text), 200)
        self.assertIn("client-supplied", text)


class BitwardenSshItem(unittest.TestCase):
    """The key lives in a native Bitwarden SSH key item (type 5), not a note."""

    def setUp(self):
        self.pem = _openssh(ed25519.Ed25519PrivateKey.generate())
        self.pub = sshkey.public_line(sshkey.load_private(self.pem))

    def test_store_builds_an_ssh_key_item(self):
        from secret_broker.backends import BwBackend
        obj = BwBackend._template("deploy", "private_key", self.pem, "org", "coll",
                                  {"ssh": True, "ssh_public_key": self.pub})
        self.assertEqual(obj["type"], 5)
        self.assertEqual(obj["sshKey"]["privateKey"], self.pem)
        self.assertEqual(obj["sshKey"]["publicKey"], self.pub)
        self.assertEqual(obj["sshKey"]["keyFingerprint"],
                         sshkey.fingerprint(sshkey.blob_from_line(self.pub)))
        self.assertNotIn("secureNote", obj)
        self.assertIsNone(obj["notes"])

    def test_reads_and_updates_the_private_key_field(self):
        from secret_broker.backends import BwBackend
        obj = {"name": "deploy", "type": 5, "sshKey": {"privateKey": "old", "publicKey": self.pub}}
        self.assertEqual(BwBackend._auto_field(obj), "private_key")
        BwBackend._apply(obj, "auto", self.pem, keep_previous=True)
        self.assertEqual(obj["sshKey"]["privateKey"], self.pem)
        self.assertEqual({f["name"]: f["value"] for f in obj["fields"]}["previous_value"], "old")

    def test_existing_bitwarden_ssh_items_are_adopted_as_signing_only(self):
        from secret_broker.backends import _auto_info
        from secret_broker.broker import Broker
        info = _auto_info({"type": 5, "name": "My Key",
                           "sshKey": {"privateKey": self.pem, "publicKey": self.pub + " me@laptop"}})
        meta = Broker._auto_meta("My Key", info)
        self.assertTrue(meta["ssh"])
        self.assertEqual(meta["vars"], {"MY_KEY_SSH_KEY": {"field": "private_key"}})
        name, entry = Broker._entry("My Key", meta)
        self.assertEqual(name, "my-key")
        self.assertTrue(entry["ssh"])
        self.assertIsNone(_auto_info({"type": 5, "sshKey": {"privateKey": self.pem}}))

    def test_ssh_secret_cannot_point_at_a_note(self):
        from secret_broker.broker import Broker
        with self.assertRaises(ValueError):
            Broker._entry("k", {"ssh": True, "ssh_public_key": self.pub,
                                "vars": {"K_SSH_KEY": {"field": "notes"}}})


class BrokerSsh(Harness):
    privkey = ed25519.Ed25519PrivateKey.generate()

    def tweak(self, cfg):
        pem = _openssh(self.privkey)
        cfg["_vault"] = {"Deploykey": {"private_key": pem}}
        cfg["secrets"]["deploy"] = {
            "vars": {"DEPLOY_SSH_KEY": {"item": "Deploykey", "field": "private_key"}},
            "allowed_hosts": [], "ssh": True,
            "ssh_public_key": sshkey.public_line(sshkey.load_private(pem))}

    def sign(self, data, flags=0, names=("deploy",)):
        return self.api("POST", "/v1/requests", {"mode": "ssh_sign", "names": list(names), "flags": flags,
                                                 "data_b64": base64.b64encode(data).decode()})

    def test_discovery_lists_the_public_key_and_no_vars(self):
        _, body = self.api("GET", "/v1/secrets")
        row = next(s for s in json.loads(body)["secrets"] if s["name"] == "deploy")
        self.assertEqual(row["vars"], [])
        self.assertTrue(row["ssh_public_key"].startswith("ssh-ed25519 "))

    def test_approved_sign_returns_a_valid_signature_and_no_key(self):
        code, body = self.sign(userauth_blob())
        self.assertEqual(code, 202)
        _, b = self.api("GET", f"/v1/requests/{json.loads(body)['id']}?wait=5")
        got = json.loads(b)
        self.assertEqual(got["status"], "approved")
        blob = base64.b64decode(got["ssh_signature"])
        _, i = _read_string(blob, 0)
        sig, _ = _read_string(blob, i)
        self.privkey.public_key().verify(sig, userauth_blob())
        with open(self.audit) as f:
            text = f.read()
        self.assertIn('"event": "ssh_signed"', text)
        self.assertIn("log in over SSH as", text)
        self.assertNotIn("PRIVATE KEY", text)
        self.assertNotIn(got["ssh_signature"], text)
        self.assertIn("log in over SSH", self.notifier.sent[0]["message"])

    def test_ssh_key_cannot_be_released_or_templated(self):
        self.assertEqual(self.create_env(["deploy"])[0], 403)
        code, _ = self.api("POST", "/v1/requests", {
            "mode": "http", "names": ["deploy"], "method": "GET", "url": "http://127.0.0.1/",
            "headers": {"X": "{{DEPLOY_SSH_KEY}}"}})
        self.assertEqual(code, 403)

    def test_sign_rejects_non_ssh_secret_bad_data_and_bad_flags(self):
        self.assertEqual(self.sign(b"x", names=("svc",))[0], 400)
        self.assertEqual(self.sign(b"")[0], 400)
        self.assertEqual(self.sign(b"x", flags=999)[0], 400)
        self.assertEqual(self.sign(b"x" * (sshkey.MAX_SIGN_DATA + 1))[0], 400)

    def test_legacy_rsa_flags_on_an_ed25519_key_still_sign(self):
        code, body = self.sign(b"payload", flags=2)
        _, b = self.api("GET", f"/v1/requests/{json.loads(body)['id']}?wait=5")
        self.assertEqual(json.loads(b)["status"], "approved")

    def test_store_ssh_key_records_the_public_key(self):
        k = ed25519.Ed25519PrivateKey.generate()
        code, body = self.api("POST", "/v1/requests", {
            "mode": "store", "names": ["newkey"], "op": "create", "ssh": True, "value": _openssh(k)})
        self.assertEqual(code, 202)
        _, b = self.api("GET", f"/v1/requests/{json.loads(body)['id']}?wait=5")
        self.assertEqual(json.loads(b)["status"], "approved")
        meta = self.disk()["secrets"]["newkey"]
        self.assertTrue(meta["ssh"])
        self.assertEqual(meta["ssh_public_key"], sshkey.public_line(sshkey.load_private(_openssh(k))))
        self.assertEqual(meta["allowed_hosts"], [])

    def test_store_ssh_rejects_encrypted_key_and_update_with_other_key(self):
        enc = _encrypted_pem()
        self.assertEqual(self.api("POST", "/v1/requests", {
            "mode": "store", "names": ["k2"], "op": "create", "ssh": True, "value": enc})[0], 400)
        self.assertEqual(self.api("POST", "/v1/requests", {
            "mode": "store", "names": ["deploy"], "op": "update",
            "value": _openssh(ed25519.Ed25519PrivateKey.generate())})[0], 400)

    def rust_agent(self):
        """A function that sends one ssh-agent message to the real `asb ssh-agent --socket` (the Rust CLI, talking
        to this broker) and returns the reply."""
        import socket
        import subprocess
        import tempfile
        import time
        d = tempfile.mkdtemp()
        os.chmod(d, 0o700)
        path = os.path.join(d, "agent.sock")
        p = subprocess.Popen([CLI, "ssh-agent", "--socket", path], stdout=subprocess.DEVNULL, stderr=subprocess.PIPE,
                             env={"PATH": os.environ["PATH"], "HOME": d, "SECRET_BROKER_URL": self.base,
                                  "SECRET_BROKER_KEY": KEY})

        def stop():
            if p.poll() is None:
                p.terminate()
                try:
                    p.wait(10)
                except subprocess.TimeoutExpired:
                    p.kill()
                    p.wait()
            p.stderr.close()
        self.addCleanup(stop)
        c = socket.socket(socket.AF_UNIX)
        self.addCleanup(c.close)
        c.settimeout(30)
        for _ in range(200):
            if p.poll() is not None:
                self.fail(f"asb ssh-agent exited {p.returncode}: {p.stderr.read()}")
            try:
                c.connect(path)
                break
            except OSError:
                time.sleep(0.05)
        else:
            self.fail("agent socket never appeared")

        def exact(n):
            buf = b""
            while len(buf) < n:
                part = c.recv(n - len(buf))
                if not part:
                    self.fail(f"the agent closed the connection after {len(buf)} of {n} bytes")
                buf += part
            return buf

        def reply(msg):
            c.sendall(_s(msg))
            return exact(struct.unpack(">I", exact(4))[0])
        return reply

    def test_agent_protocol_end_to_end(self):
        REQUEST_IDENTITIES, IDENTITIES_ANSWER, SIGN_REQUEST, SIGN_RESPONSE, FAILURE = 11, 12, 13, 14, 5
        agent_reply = self.rust_agent()
        ids = agent_reply(bytes([REQUEST_IDENTITIES]))
        self.assertEqual(ids[0], IDENTITIES_ANSWER)
        self.assertEqual(struct.unpack_from(">I", ids, 1)[0], 1)
        blob, _ = _read_string(ids, 5)
        data = userauth_blob()
        reply = agent_reply(bytes([SIGN_REQUEST]) + _s(blob) + _s(data) + struct.pack(">I", 0))
        self.assertEqual(reply[0], SIGN_RESPONSE)
        sigblob, _ = _read_string(reply, 1)
        _, i = _read_string(sigblob, 0)
        sig, _ = _read_string(sigblob, i)
        self.privkey.public_key().verify(sig, data)
        unknown = agent_reply(bytes([SIGN_REQUEST]) + _s(b"nope") + _s(data) + struct.pack(">I", 0))
        self.assertEqual(unknown, bytes([FAILURE]))
        self.assertEqual(agent_reply(bytes([99])), bytes([FAILURE]))


class BrokerSshAutoApprove(BrokerSsh):
    """`approval: allow` on an SSH key auto-approves signing, but only up to
    risk.auto_approve_max; SSH is rated HIGH, so only `high` lets it through."""
    auto_max = "high"
    approval = "allow"
    # the inherited test expects a notification, which an auto-approved signature does not send
    test_approved_sign_returns_a_valid_signature_and_no_key = None

    def tweak(self, cfg):
        super().tweak(cfg)
        cfg["secrets"]["deploy"]["approval"] = self.approval
        cfg["risk"] = {"auto_approve_max": self.auto_max}

    def test_allow_key_signs_without_a_prompt_at_high(self):
        code, body = self.sign(userauth_blob())
        self.assertEqual(code, 202)
        _, b = self.api("GET", f"/v1/requests/{json.loads(body)['id']}?wait=5")
        self.assertEqual(json.loads(b)["status"], "approved")
        self.assertEqual(self.notifier.sent, [])             # nobody was asked


class BrokerSshAutoApproveBelowHigh(BrokerSshAutoApprove):
    auto_max = "medium"

    def test_allow_key_signs_without_a_prompt_at_high(self):
        self.sign(userauth_blob())                            # HIGH > medium: a human is asked
        self.assertTrue(self.notifier.sent)


class BrokerSshPromptKeyAtHigh(BrokerSshAutoApprove):
    approval = "prompt"

    def test_allow_key_signs_without_a_prompt_at_high(self):
        self.sign(userauth_blob())                            # not an `allow` key: still asks
        self.assertTrue(self.notifier.sent)


class BrokerSshDenied(BrokerSsh):
    decision = "deny"

    def test_denied_sign_returns_failure_to_the_agent(self):
        os.environ["SECRET_BROKER_URL"], os.environ["SECRET_BROKER_KEY"] = self.base, KEY
        self.addCleanup(lambda: [os.environ.pop(k, None) for k in ("SECRET_BROKER_URL", "SECRET_BROKER_KEY")])
        code, body = self.sign(b"x")
        _, b = self.api("GET", f"/v1/requests/{json.loads(body)['id']}?wait=5")
        self.assertEqual(json.loads(b)["status"], "denied")

    # the inherited approve-path tests do not apply when the phone says no
    test_approved_sign_returns_a_valid_signature_and_no_key = None
    test_legacy_rsa_flags_on_an_ed25519_key_still_sign = None
    test_store_ssh_key_records_the_public_key = None
    test_agent_protocol_end_to_end = None


class AgentSocket(unittest.TestCase):
    """`asb ssh-agent --socket PATH`: the long-lived form a service uses."""
    CLI = CLI

    def start(self, path):
        import subprocess
        return subprocess.Popen([self.CLI, "ssh-agent", "--socket", path],
                                stderr=subprocess.PIPE, text=True,
                                env={**os.environ, "SECRET_BROKER_URL": "http://127.0.0.1:1",
                                     "SECRET_BROKER_KEY": "k"})

    def wait_for(self, path):
        import time
        import socket
        for _ in range(100):
            probe = socket.socket(socket.AF_UNIX)
            try:
                probe.connect(path)
                return
            except OSError:
                pass
            finally:
                probe.close()
            time.sleep(0.05)
        self.fail("agent socket never appeared")

    def test_fixed_socket_lifecycle(self):
        import signal
        import socket
        import stat
        import tempfile
        d = tempfile.mkdtemp()
        os.chmod(d, 0o700)
        path = os.path.join(d, "agent.sock")
        dead = socket.socket(socket.AF_UNIX)            # a stale socket from a dead agent
        dead.bind(path)
        dead.close()
        p = self.start(path)
        self.addCleanup(lambda: p.poll() is None and p.kill())
        self.wait_for(path)
        self.assertTrue(stat.S_ISSOCK(os.stat(path).st_mode))
        self.assertEqual(stat.S_IMODE(os.stat(path).st_mode), 0o600)
        # a second agent must not steal a live socket
        q = self.start(path)
        self.assertNotEqual(q.wait(10), 0)
        self.assertIn("already listening", q.stderr.read())
        c = socket.socket(socket.AF_UNIX)
        c.connect(path)                                 # still the first agent
        c.close()
        p.send_signal(signal.SIGTERM)
        self.assertEqual(p.wait(10), 0)
        self.assertFalse(os.path.exists(path))

    def test_does_not_replace_a_regular_file(self):
        import tempfile
        d = tempfile.mkdtemp()
        os.chmod(d, 0o700)
        path = os.path.join(d, "agent.sock")
        with open(path, "w") as f:
            f.write("precious")
        p = self.start(path)
        self.assertNotEqual(p.wait(10), 0)
        self.assertIn("not a socket", p.stderr.read())
        with open(path) as f:
            self.assertEqual(f.read(), "precious")

    def test_refuses_a_shared_directory(self):
        import tempfile
        d = tempfile.mkdtemp()
        os.chmod(d, 0o777)
        p = self.start(os.path.join(d, "agent.sock"))
        self.assertNotEqual(p.wait(10), 0)
        self.assertIn("not writable by others", p.stderr.read())


if __name__ == "__main__":
    unittest.main()
