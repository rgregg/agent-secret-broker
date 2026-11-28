"""WebSocket binary frames: delivered as base64 when clean, withheld (and audited) when they carry the
credential, checked as if cut at both ends because a secret may straddle two frames. The CLI cases run the
real Rust binary (the Python client gets no new features)."""
import _fast  # noqa: F401  (test-only: prompt server shutdown, fake-clock helpers)
import base64
import json
import os
import shutil
import subprocess
import sys
import unittest

sys.path.insert(0, os.path.dirname(__file__))
sys.path.insert(0, os.path.join(os.path.dirname(__file__), ".."))
import test_ws_sessions as tw  # noqa: E402
from test_sessions import KEY  # noqa: E402

ROOT = os.path.join(os.path.dirname(os.path.abspath(__file__)), "..")
TOKEN = tw.TOKEN
assert len(TOKEN) >= 12
PNG = b"\x89PNG\r\n\x1a\n" + bytes(range(256))          # not UTF-8


def b64(b):
    return base64.b64encode(b).decode("ascii")


class BinaryFrames(tw.WsBase):
    def send_bin(self, sid, raw):
        self.wsend(sid, "BINB64:" + b64(raw))

    def test_a_clean_binary_frame_is_delivered_with_its_exact_bytes(self):
        sid = self.wopen()
        self.send_bin(sid, PNG)
        f = self.frames_until(sid, 1)[0]
        self.assertEqual((f["type"], f["bytes"], f["b64"]), ("binary", len(PNG), b64(PNG)))
        self.assertNotIn("withheld", f)
        self.assertEqual(base64.b64decode(f["b64"]), PNG)

    def test_a_clean_frame_counts_at_its_base64_length_against_the_queue(self):
        sid = self.wopen()
        self.send_bin(sid, PNG)
        s = self.sess()
        with s.cond:
            self.assertTrue(s.cond.wait_for(lambda: len(s.queue) == 1, 10))
            self.assertEqual(s.qbytes, len(b64(PNG)))

    def test_a_frame_with_the_secret_is_withheld_audited_and_the_session_goes_on(self):
        sid = self.wopen()
        for raw in (b"\xff\xfe" + TOKEN.encode() + b"\x80", b"\xff" + TOKEN.encode().hex().encode() + b"\x80"):
            self.send_bin(sid, raw)
            f = self.frames_until(sid, 1)[0]
            self.assertEqual((f["type"], f["bytes"], f["withheld"]), ("binary", len(raw), "credential"))
            self.assertNotIn("b64", f)
            self.assertNotIn(TOKEN, json.dumps(f))
        self.wsend(sid, "ECHO:{\"ok\": 1}")
        self.assertEqual(self.frames_until(sid, 1)[0]["data"], "{\"ok\": 1}")
        ev = self.audit_events("ws_frame_withheld")
        self.assertEqual(len(ev), 2)
        self.assertEqual({e["session"] for e in ev}, {self.sess().pid})
        self.assertEqual(sorted(e["bytes"] for e in ev), sorted([len(TOKEN) + 3, len(TOKEN.encode().hex()) + 2]))
        self.assertNotIn(TOKEN, json.dumps(ev))
        self.assertFalse(self.sess().dead)

    def test_a_secret_split_over_two_frames_is_withheld_in_both(self):
        sid = self.wopen()
        t = TOKEN.encode()
        self.send_bin(sid, b"\xff\xfe" + t[:12])            # ends inside the secret
        self.send_bin(sid, t[9:] + b"\x80\x81")             # starts inside it
        fs = self.frames_until(sid, 2)
        self.assertEqual([f.get("withheld") for f in fs], ["credential", "credential"])
        self.assertTrue(all("b64" not in f for f in fs))
        self.assertEqual(len(self.audit_events("ws_frame_withheld")), 2)

    def test_a_short_overlap_is_not_a_hit(self):
        sid = self.wopen()
        self.send_bin(sid, b"\xff" + TOKEN.encode()[:4])
        f = self.frames_until(sid, 1)[0]
        self.assertEqual(f["b64"], b64(b"\xff" + TOKEN.encode()[:4]))

    def test_text_frames_are_still_masked(self):
        sid = self.wopen()
        self.wsend(sid, "TOKEN")
        self.assertEqual(self.frames_until(sid, 1)[0]["data"], "your token is ***")


@unittest.skipUnless(shutil.which("cargo"), "needs a Rust toolchain")
class RustRecv(tw.WsBase):
    binary = None

    @classmethod
    def setUpClass(cls):
        super().setUpClass()
        r = subprocess.run(["cargo", "build", "-q", "-p", "asb-cli"], cwd=ROOT, capture_output=True, text=True)
        if r.returncode:
            raise unittest.SkipTest("cargo build failed: " + r.stderr[-300:])
        cls.binary = os.path.join(ROOT, "target", "debug", "asb")

    def asb(self, sid, *args):
        env = {"PATH": os.environ["PATH"], "HOME": self.dir, "SECRET_BROKER_URL": self.base,
               "SECRET_BROKER_KEY": KEY, "ASB_WS_SESSION": sid}
        p = subprocess.run([self.binary, "ws", *args], env=env, capture_output=True, text=True, timeout=60)
        self.out.extend([p.stdout, p.stderr])
        return p.returncode, p.stdout, p.stderr

    def test_recv_json_prints_the_binary_frame_and_default_says_how_to_get_it(self):
        sid = self.wopen()
        self.wsend(sid, "BINB64:" + b64(PNG))
        s = self.sess()
        with s.cond:
            self.assertTrue(s.cond.wait_for(lambda: len(s.queue) == 1, 10))
        rc, out, err = self.asb(sid, "recv", "--wait", "1")
        self.assertEqual((rc, out), (0, ""))
        self.assertIn(f"asb: binary frame ({len(PNG)} bytes); use --json to receive it", err)
        self.wsend(sid, "BINB64:" + b64(PNG))
        with s.cond:
            self.assertTrue(s.cond.wait_for(lambda: len(s.queue) == 1, 10))
        rc, out, err = self.asb(sid, "recv", "--wait", "1", "--json")
        self.assertEqual(rc, 0, err)
        f = json.loads(out)["frames"][0]
        self.assertEqual((f["type"], f["bytes"], f["b64"]), ("binary", len(PNG), b64(PNG)))

    def test_a_withheld_frame_says_so_on_stderr(self):
        sid = self.wopen()
        raw = b"\xff" + TOKEN.encode() + b"\x80"
        self.wsend(sid, "BINB64:" + b64(raw))
        s = self.sess()
        with s.cond:
            self.assertTrue(s.cond.wait_for(lambda: len(s.queue) == 1, 10))
        rc, out, err = self.asb(sid, "recv", "--wait", "1")
        self.assertEqual(out, "")
        self.assertIn(f"asb: binary frame ({len(raw)} bytes) withheld: it contained the credential", err)
        self.assertNotIn(TOKEN, err)


if __name__ == "__main__":
    unittest.main()
