"""WebSocket binary frames: delivered as base64 when clean, withheld (and audited) when they carry the
credential, judged against one rolling byte buffer per session shared with text frames, so a secret split over
any number of frames of either type gives away at most MIN_LEN - 1 bytes. The CLI cases run the
real Rust binary (the Python client gets no new features)."""
import _fast  # noqa: F401  (test-only: prompt server shutdown, fake-clock helpers)
import base64
import json
import os
import random
import shutil
import subprocess
import sys
import unittest

sys.path.insert(0, os.path.dirname(__file__))
sys.path.insert(0, os.path.join(os.path.dirname(__file__), ".."))
import test_ws_sessions as tw  # noqa: E402
from test_sessions import KEY  # noqa: E402
from secret_broker import masking, wssessions as W  # noqa: E402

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
        self.assertTrue(all(e.get("client_id") for e in ev))      # client-scoped, so the agent's audit view shows it
        self.assertEqual(sorted(e["bytes"] for e in ev), sorted([len(TOKEN) + 3, len(TOKEN.encode().hex()) + 2]))
        self.assertNotIn(TOKEN, json.dumps(ev))
        self.assertFalse(self.sess().dead)

    def test_a_secret_split_over_two_frames_is_withheld_in_both(self):
        sid = self.wopen()
        t = TOKEN.encode()
        self.send_bin(sid, b"\xff\xfe" + t[:12])            # ends inside the secret
        self.send_bin(sid, t[12:] + b"\x80\x81")            # and goes on with it
        fs = self.frames_until(sid, 2)
        self.assertEqual([f.get("withheld") for f in fs], ["credential", "credential"])
        self.assertTrue(all("b64" not in f for f in fs))
        self.assertEqual(len(self.audit_events("ws_frame_withheld")), 2)

    def test_a_short_overlap_is_not_a_hit(self):
        sid = self.wopen()
        self.send_bin(sid, b"\xff" + TOKEN.encode()[:4])
        f = self.frames_until(sid, 1)[0]
        self.assertEqual(f["b64"], b64(b"\xff" + TOKEN.encode()[:4]))

    def test_a_secret_in_four_byte_binary_frames_gives_away_at_most_seven_bytes(self):
        sid = self.wopen()
        t = TOKEN.encode()
        for i in range(0, len(t), 4):
            self.send_bin(sid, t[i:i + 4])
        self.send_bin(sid, b"\x00\x01")
        fs = self.frames_until(sid, 7)
        self.assertEqual([f.get("withheld") for f in fs], [None] + ["credential"] * 5 + [None])
        got = b"".join(base64.b64decode(f["b64"]) for f in fs if "b64" in f)
        self.assertEqual(got, t[:4] + b"\x00\x01")
        self.assertEqual(len(self.audit_events("ws_frame_withheld")), 5)

    def test_a_held_text_then_a_binary_frame_completing_the_secret(self):
        sid = self.wopen()
        self.wsend(sid, "ECHO:hello " + TOKEN[:10])
        self.send_bin(sid, TOKEN[10:].encode() + b"\xff")
        fs = self.frames_until(sid, 3)
        self.assertEqual([f.get("data") for f in fs[:2]], ["hello ", masking.MARK])
        self.assertEqual(fs[2]["withheld"], "credential")

    def test_text_frames_are_still_masked(self):
        sid = self.wopen()
        self.wsend(sid, "TOKEN")
        self.assertEqual(self.frames_until(sid, 1)[0]["data"], "your token is ***")


SEC = "Zq7-Lm2pVx9-Rt4kWc8-Hy3J"       # 24 bytes
assert len(SEC) == 24


def longest_piece(blob, secret=SEC):
    """The longest run of `secret` (as bytes) that occurs in `blob`."""
    sb = secret.encode()
    best = 0
    for i in range(len(sb)):
        for j in range(i + best + 1, len(sb) + 1):
            if sb[i:j] in blob:
                best = j - i
            else:
                break
    return best


class Session:
    """A WsSession's receive side without a connection: feed it messages, read what the agent would get."""

    def __init__(self, values=(SEC,)):
        s = W.WsSession.__new__(W.WsSession)
        s.masker = masking.get_masker(list(values))
        s.hold = ""
        s.guard = masking.FrameGuard(s.masker)
        s.withheld = []
        s.on_withheld = s.withheld.append
        self.s, self.entries = s, []

    def text(self, t):
        got = [e for e, _ in self.s._receive(("text", t))]
        self.entries += got
        return got

    def binary(self, raw):
        got = [e for e, _ in self.s._receive(("binary", len(raw), raw))]
        self.entries += got
        return got

    def delivered(self):
        """Every byte handed to the agent, in order (text as UTF-8, binary decoded)."""
        out = b""
        for e in self.entries:
            if e["type"] == "text":
                out += e["data"].encode()
            elif "b64" in e:
                out += base64.b64decode(e["b64"])
        return out


class CrossFrame(unittest.TestCase):
    """One rolling byte buffer per session, shared by text and binary frames (ruling L): at most MIN_LEN - 1 bytes
    of a secret reach the agent, however the upstream splits it."""

    def test_a_secret_in_six_binary_frames_of_four_bytes(self):
        x = Session()
        x.binary(b"\x00\x01\x02 ordinary")
        sb = SEC.encode()
        got = [x.binary(sb[i:i + 4])[0] for i in range(0, 24, 4)]
        # the first piece (4 bytes) goes; the one that brings the overlap to 8 bytes, and every later one, do not
        self.assertEqual([g.get("withheld") for g in got], [None] + ["credential"] * 5)
        self.assertEqual(x.s.withheld, [4] * 5)
        after = x.binary(b"\x00\x00 after")[0]
        self.assertNotIn("withheld", after)        # the secret lies wholly in earlier bytes
        self.assertLessEqual(longest_piece(x.delivered()), 7)
        self.assertEqual(x.delivered(), b"\x00\x01\x02 ordinary" + sb[:4] + b"\x00\x00 after")

    def test_every_split_of_binary_frames_delivers_at_most_seven_bytes(self):
        sb = SEC.encode()
        for n in range(1, 9):
            x = Session()
            x.binary(b"\xff\xfe")
            for i in range(0, 24, n):
                x.binary(sb[i:i + n])
            x.binary(b"\xff")
            self.assertLessEqual(longest_piece(x.delivered()), 7, n)

    def test_alternating_text_and_binary_frames(self):
        sb = SEC.encode()
        for first in ("text", "binary"):
            x = Session()
            x.text("hello")
            for k, i in enumerate(range(0, 24, 4)):
                kind = first if k % 2 == 0 else ("binary" if first == "text" else "text")
                getattr(x, kind)(SEC[i:i + 4] if kind == "text" else sb[i:i + 4])
            x.text("after it")
            x.binary(b"\x00 after it")
            blob = x.delivered()
            self.assertLessEqual(longest_piece(blob), 7, first)
            bins = [e for e in x.entries if e["type"] == "binary"]
            held = bins[:-1] if first == "text" else bins[1:-1]     # a 4-byte first piece may go
            self.assertTrue(all(e.get("withheld") for e in held), (first, bins))
            self.assertNotIn("withheld", bins[-1])
            self.assertTrue(blob.endswith(b"after it\x00 after it"), (first, blob))

    def test_a_held_text_then_a_binary_frame_that_completes_the_secret(self):
        x = Session()
        self.assertEqual([e["data"] for e in x.text("hello " + SEC[:10])], ["hello "])     # the rest is held
        got = x.binary(SEC[10:].encode() + b"\xff")
        self.assertEqual(got[0], {"type": "text", "data": masking.MARK})                    # flushed as MARK
        self.assertEqual((got[1]["type"], got[1]["withheld"]), ("binary", "credential"))
        self.assertEqual(x.s.hold, "")
        self.assertLessEqual(longest_piece(x.delivered()), 7)

    def test_a_held_text_then_an_ordinary_binary_frame(self):
        x = Session()
        x.text("hello " + SEC[:3])
        got = x.binary(b"\x00\x01\x02\x03")
        self.assertEqual(got[0]["data"], masking.MARK)        # never the held text
        self.assertNotIn("withheld", got[1])

    def test_a_binary_prefix_then_a_text_frame_with_the_rest(self):
        x = Session()
        b = x.binary(b"\xff" + SEC[:10].encode())[0]
        self.assertEqual(b["withheld"], "credential")
        self.assertEqual([e["data"] for e in x.text(SEC[10:] + " tail")], [masking.MARK])
        long = SEC[10:] + " " + "z" * 2000
        y = Session()
        y.binary(b"\xff" + SEC[:10].encode())
        data = y.text(long)[0]["data"]
        self.assertTrue(data.startswith(masking.MARK) and data.endswith("z" * 100), data)
        self.assertLessEqual(longest_piece(x.delivered()), 7)
        self.assertLessEqual(longest_piece(y.delivered()), 7)

    def test_a_short_binary_start_then_a_text_frame_with_the_rest(self):
        x = Session()
        x.binary(b"\xff" + SEC[:7].encode())                 # 7 bytes: under the rule, delivered
        self.assertEqual([e["data"] for e in x.text(SEC[7:] + " tail")], [masking.MARK])
        self.assertLessEqual(longest_piece(x.delivered()), 7)

    def test_a_text_after_an_earlier_masked_secret_is_left_alone(self):
        x = Session()
        self.assertEqual(x.text("token " + SEC)[0]["data"], "token ***")
        self.assertEqual(x.text(" and more")[0]["data"], " and more")
        self.assertNotIn("withheld", x.binary(b"\x00\x01")[0])

    def test_text_to_text_hold_back_is_unchanged(self):
        x = Session()
        self.assertEqual([e["data"] for e in x.text("a " + SEC[:6])], ["a "])
        self.assertEqual([e["data"] for e in x.text(SEC[6:] + " b")], ["*** b"])

    def test_the_stream_starting_inside_a_secret(self):
        x = Session()
        self.assertEqual(x.binary(SEC[5:].encode())[0]["withheld"], "credential")   # a leading suffix, 19 bytes
        self.assertNotIn("withheld", x.binary(b"\x00 next")[0])
        y = Session()
        self.assertEqual(y.text(SEC[5:] + " tail")[0]["data"], masking.MARK)

    def test_a_head_hit_never_cuts_a_later_whole_secret_at_the_window(self):
        w = Session().s.guard.window
        for first in (10, 7):
            for start in range(w - len(SEC) - 2, w + 3):          # the second occurrence straddles the window end
                x = Session()
                x.binary(b"\xff" + SEC[:first].encode())
                rest = SEC[first:]
                x.text(rest + "." * (start - len(rest)) + SEC + " tail")
                self.assertLessEqual(longest_piece(x.delivered()), 7, (first, start))

    def test_a_head_hit_then_a_secret_straddling_the_window_and_cut_at_the_frame_end(self):
        w = Session().s.guard.window
        pct = "".join("%%%02X" % c for c in SEC.encode())
        for form, dec in ((SEC, False), (pct, True)):
            for start in (w - 20, w - 5, w - 1):
                for cut in range(1, len(form)):
                    if start + cut <= w:
                        continue                                   # the frame must end after the window
                    x = Session()
                    x.binary(b"\xff" + SEC[:10].encode())
                    x.text(SEC[10:] + "." * (start - 14) + form[:cut])
                    x.text(form[cut:] + " tail")
                    got = x.delivered()
                    if dec:
                        got = __import__("urllib.parse").parse.unquote_to_bytes(got)
                    self.assertLessEqual(longest_piece(got), 7, (dec, start, cut))

    def test_after_a_head_hit_the_hold_matches_the_buffer(self):
        x = Session()
        x.binary(b"\xff" + SEC[:10].encode())
        got = [e["data"] for e in x.text(SEC[10:] + "." * 500 + " then " + SEC[:6])]
        self.assertEqual(len(got), 1)
        self.assertTrue(got[0].startswith(masking.MARK) and got[0].endswith(". then "), got)
        self.assertEqual(x.s.hold, SEC[:6])
        self.assertTrue(x.s.guard.buf.endswith(SEC[:6].encode()))
        self.assertEqual([e["data"] for e in x.text(SEC[6:] + " end")], ["*** end"])

    def test_a_percent_escaped_prefix_at_a_text_end_is_held(self):
        pct = "".join("%%%02X" % c for c in SEC.encode())
        for cut in (27, 28, 29, 30, 31, 50):                       # 9+ decoded bytes, some ending inside an escape
            x = Session()
            self.assertEqual([e["data"] for e in x.text("a " + pct[:cut])], ["a "], cut)
            self.assertEqual([e["data"] for e in x.text(pct[cut:] + " b")], ["*** b"], cut)
            y = Session()                                           # then a binary frame: flushed as MARK
            y.text("a " + pct[:cut])
            got = y.binary(SEC.encode()[10:] + b"\xff")
            self.assertEqual(got[0]["data"], masking.MARK, cut)
            z = Session()                                           # and at the end of the connection
            z.text("a " + pct[:cut])
            self.assertEqual(z.s.hold, pct[:cut])
        x = Session()                                               # 7 decoded bytes: under the rule
        self.assertEqual([e["data"] for e in x.text("a " + pct[:21])], ["a " + pct[:21]])

    def test_a_held_percent_secret_completed_one_escape_digit_later_is_masked_whole(self):
        pct = "".join("%%%02x" % c for c in SEC.encode())
        x = Session()
        for piece in (pct[:20], pct[20:40], pct[40:-3], pct[-3:-2], pct[-2:], " end"):
            x.text(piece)
        dec = __import__("urllib.parse").parse.unquote_to_bytes(x.delivered())
        self.assertLessEqual(longest_piece(dec), 7)
        self.assertTrue(dec.endswith(b" end"))
        sec = "rl9tGMp6kHXVMFM2YsFMyatW"                # found by fuzzing: the hold kept only a literal "7"
        x = Session([sec])
        for piece in ("]{|!.]{<{][%72%6c%39%74%47%4d%70%36", "%6b%4", "8", "%58%5", "6%4d", "%46%4d%32%59%",
                      "73", "%46%4", "d%", "79%61%74", "%", "57", "]", "!>::"):
            x.text(piece)
        dec = __import__("urllib.parse").parse.unquote_to_bytes(x.delivered())
        self.assertLessEqual(longest_piece(dec, sec), 7)

    def test_ordinary_binary_traffic_is_never_withheld(self):
        rnd = random.Random(7)
        x = Session()
        sent = b""
        for _ in range(3000):
            raw = bytes(rnd.randrange(256) for _ in range(rnd.randrange(0, 120)))
            sent += raw
            self.assertNotIn("withheld", x.binary(raw)[0])
        self.assertEqual(x.delivered(), sent)
        self.assertEqual(x.s.withheld, [])

    def test_a_percent_encoded_secret_split_across_frames(self):
        for case in ("%%%02X", "%%%02x"):
            enc = "".join(case % c for c in SEC.encode()).encode()     # 72 bytes, every byte escaped
            for n in (2, 4, 5, 9, 13):
                x = Session()
                x.binary(b"\xff")
                for i in range(0, len(enc), n):
                    x.binary(enc[i:i + n])
                x.binary(b"\xfe")
                dec = __import__("urllib.parse").parse.unquote_to_bytes(x.delivered())
                self.assertLessEqual(longest_piece(dec), 7, (case, n))
                self.assertTrue(x.s.withheld, (case, n))
                self.assertNotIn("withheld", x.entries[-1])
        x = Session()                                   # and across text and binary
        enc = "".join("%%%02X" % c for c in SEC.encode())
        x.binary(enc[:30].encode())
        self.assertEqual(x.entries[-1]["withheld"], "credential")
        self.assertEqual(x.text(enc[30:] + " tail")[0]["data"], masking.MARK)

    def test_a_case_changed_secret_split_across_frames(self):
        x = Session()
        sb = SEC.upper().encode()
        for i in range(0, 24, 4):
            x.binary(sb[i:i + 4])
        self.assertLessEqual(longest_piece(x.delivered().lower(), SEC.lower()), 7)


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
