"""Binary-safe, in-memory response bodies for plain http, session and plan calls.

A body that is not valid UTF-8 arrives as `body_b64` (exact bytes); one that holds a credential form is
refused (`credential_in_response`); text keeps today's masking and gains `truncated` / `body_bytes`. The
CLI cases run the real Rust binary (the Python client gets no new features).
"""
import _fast  # noqa: F401  (test-only: prompt server shutdown, fake-clock helpers)
import base64
import gzip
import http.server
import json
import os
import shutil
import subprocess
import sys
import tempfile
import threading
import unittest
from unittest import mock

sys.path.insert(0, os.path.dirname(__file__))
sys.path.insert(0, os.path.join(os.path.dirname(__file__), ".."))
import plan_base  # noqa: E402
import test_sessions as ts  # noqa: E402
from secret_broker import masking  # noqa: E402

ROOT = os.path.join(os.path.dirname(os.path.abspath(__file__)), "..")
JPEG = b"\xff\xd8\xff\xe0" + bytes((i * 7 + 3) % 256 for i in range(1996))     # 2,000 bytes, not UTF-8
assert len(JPEG) == 2000
try:
    JPEG.decode("utf-8")
    raise AssertionError("the fixture must not be UTF-8")
except UnicodeDecodeError:
    pass
LEAKY = b"\xff\xd8\xff\xe0" + b"junk" + ts.PASSWORD.encode() + b"\x80\x81" * 50
PLAN_LEAKY = b"\xff\xd8\xff\xe0" + plan_base.SVC_VALUE.encode() + b"\x80\x81" * 50
TEXT = b"a" * 1_500_000
GZ = gzip.compress(b"hello hello hello")


def routes(handler, path, secret):
    if path == "/jpeg":
        return handler._send(200, None, [("Content-Type", "image/jpeg")], raw=JPEG)
    if path == "/leaky":
        return handler._send(200, None, raw=PLAN_LEAKY if secret == "plan" else LEAKY)
    if path == "/text":
        return handler._send(200, None, raw=TEXT)
    if path == "/dupenc":
        return handler._send(200, None, [("Content-Encoding", "identity"), ("Content-Encoding", "gzip")], raw=GZ)
    if path == "/gz":
        return handler._send(200, None, [("Content-Encoding", "gzip")], raw=GZ)
    return None


class BinUnifi(ts.Unifi):
    def do_GET(self):
        if routes(self, self.path.split("?")[0], "unifi") is None:
            super().do_GET()


class BinStub(plan_base.Stub):
    def _handle(self):
        path = self.path.split("?")[0]
        if self.command == "GET" and path == "/v1/accounts/gz":
            self.send_response(200)
            self.send_header("Content-Encoding", "gzip")
            self.send_header("Content-Length", str(len(GZ)))
            self.end_headers()
            self.wfile.write(GZ)
            return
        if self.command == "GET" and path in ("/v1/accounts/jpeg", "/v1/accounts/leaky", "/v1/accounts/text"):
            n = int(self.headers.get("Content-Length", 0))
            self.rfile.read(n) if n else b""
            raw = {"jpeg": JPEG, "leaky": PLAN_LEAKY, "text": TEXT}[path.rsplit("/", 1)[1]]
            self.send_response(200)
            self.send_header("Content-Length", str(len(raw)))
            self.end_headers()
            self.wfile.write(raw)
            return
        super()._handle()

    do_GET = _handle


def unwrap(res):
    return res["http"]


class Sessions(ts.SBase):
    def setUp(self):
        p = mock.patch.object(ts, "Unifi", BinUnifi)
        p.start()
        self.addCleanup(p.stop)
        super().setUp()

    def plain(self, path):
        code, text = self.as_client(ts.KEY, "POST", "/v1/requests", {
            "mode": "http", "names": ["unifi"], "method": "GET", "url": self.url(path), "headers": {}, "source": "t@box"})
        self.assertEqual(code, 202, text)
        j = json.loads(text)
        return j if j["status"] == "failed" else self.result(j["id"])

    def test_jpeg_bytes_arrive_exact(self):
        self.broker.cfg["secrets"]["unifi"]["approval"] = "allow"
        res = self.plain("/jpeg")
        h = unwrap(res)
        self.assertEqual(base64.b64decode(h["body_b64"]), JPEG)
        self.assertNotIn("body", h)
        self.assertEqual((h["truncated"], h["body_bytes"]), (False, 2000))
        sid = self.open()
        h = unwrap(self.call(sid, "GET", "/jpeg")[1])
        self.assertEqual(base64.b64decode(h["body_b64"]), JPEG)
        self.assertEqual((h["truncated"], h["body_bytes"]), (False, 2000))

    def test_binary_with_secret_refused(self):
        self.broker.cfg["secrets"]["unifi"]["approval"] = "allow"
        res = self.plain("/leaky")
        self.assertEqual(res["status"], "failed", res)
        self.assertIn("credential_in_response", res["error"])
        self.assertNotIn(ts.PASSWORD, json.dumps(res))
        ev = self.events("http_executed")[-1]
        self.assertEqual(ev["refused"], "credential_in_binary")
        sid = self.open()
        code, res = self.call(sid, "GET", "/leaky")
        self.assertIn("credential_in_response", json.dumps(res))
        self.assertNotIn("http", res)
        self.assertEqual(self.events("http_executed")[-1]["refused"], "credential_in_binary")
        self.assertNotIn(ts.PASSWORD, self.audit_text())

    def test_gzip_response_refused(self):
        self.broker.cfg["secrets"]["unifi"]["approval"] = "allow"
        res = self.plain("/gz")
        self.assertEqual(res["status"], "failed", res)
        self.assertIn("encoded_response", res["error"])
        self.assertEqual(self.events("http_executed")[-1]["refused"], "encoded_response")
        sid = self.open()
        code, res = self.call(sid, "GET", "/gz")
        self.assertIn("encoded_response", json.dumps(res))
        self.assertNotIn("http", res)
        self.assertEqual(self.events("http_executed")[-1]["refused"], "encoded_response")

    def test_duplicate_content_encoding_header_refused(self):
        self.broker.cfg["secrets"]["unifi"]["approval"] = "allow"
        res = self.plain("/dupenc")
        self.assertEqual(res["status"], "failed", res)
        self.assertIn("encoded_response", res["error"])

    def test_text_unchanged_and_truncated_flag(self):
        self.broker.cfg["secrets"]["unifi"]["approval"] = "allow"
        h = unwrap(self.plain("/text"))
        self.assertEqual((h["truncated"], h["body_bytes"], len(h["body"])), (True, 1_000_000, 1_000_000))
        sid = self.open()
        h = unwrap(self.call(sid, "GET", "/text")[1])
        self.assertEqual((h["truncated"], h["body_bytes"]), (True, 1_000_000))
        h = unwrap(self.call(sid, "GET", "/echo")[1])
        self.assertEqual(h["truncated"], False)
        self.assertEqual(h["body_bytes"], len(h["body"].encode()))


class Plans(plan_base.PBase):
    def setUp(self):
        p = mock.patch.object(plan_base, "Stub", BinStub)
        p.start()
        self.addCleanup(p.stop)
        super().setUp()

    def test_jpeg_and_refusal_and_truncation(self):
        pid = self.approve(self.manifest(rules=[self.read_rule(path_prefix="/v1/accounts", max_uses=9)]))
        hdr = {"Authorization": "Bearer {{SVC_TOKEN}}"}
        code, r = self.call(pid, "svc", "GET", "/v1/accounts/jpeg", headers=hdr)
        self.assertEqual(base64.b64decode(r["http"]["body_b64"]), JPEG)
        code, r = self.call(pid, "svc", "GET", "/v1/accounts/text", headers=hdr)
        self.assertEqual((r["http"]["truncated"], r["http"]["body_bytes"]), (True, 1_000_000))
        code, r = self.call(pid, "svc", "GET", "/v1/accounts/leaky", headers=hdr)
        self.assertEqual(r["status"], "failed", r)
        self.assertIn("credential_in_response", r["error"])
        self.assertNotIn(plan_base.SVC_VALUE, json.dumps(r))
        self.assertEqual(self.events("http_executed")[-1]["refused"], "credential_in_binary")
        code, r = self.call(pid, "svc", "GET", "/v1/accounts/gz", headers=hdr)
        self.assertEqual(r["status"], "failed", r)
        self.assertIn("encoded_response", r["error"])
        self.assertEqual(self.events("http_executed")[-1]["refused"], "encoded_response")


class Unit(unittest.TestCase):
    def test_response_body_shapes(self):
        m = masking.get_masker(["SECRETSECRET1"])
        self.assertEqual(masking.response_body(m, b"hi", 10, 100), {"body": "hi", "truncated": False, "body_bytes": 2})
        b = masking.response_body(m, JPEG, 100, 1000)
        self.assertEqual((base64.b64decode(b["body_b64"]), b["truncated"], b["body_bytes"]), (JPEG[:100], True, 100))
        with self.assertRaises(masking.CredentialInBody):
            masking.response_body(m, b"\xff\xfeSECRETSECRET1", 100, 1000)
        # a text body cut mid-character by the read limit is still text
        raw = ("é" * 10).encode()[:-1]
        self.assertIn("body", masking.response_body(m, raw, 5, len(raw)))
        # ... but the same bytes at a real end of data are binary
        self.assertIn("body_b64", masking.response_body(m, raw, 5, len(raw) + 1))

    def test_binary_partial_forms_are_refused(self):
        m = masking.get_masker(["SuperSecretToken12345"])
        with self.assertRaises(masking.CredentialInBody):       # leading suffix (15 bytes)
            masking.response_body(m, b"ecretToken12345\xff\xfe\x00", 100, 1000)
        with self.assertRaises(masking.CredentialInBody):       # prefix at the cut, inside the margin
            masking.response_body(m, b"\xff" * 90 + b"SuperSecretT", 100, 1000)
        # an overlap under 8 bytes is not a hit; a prefix at real EOF (nothing cut) is just bytes
        self.assertIn("body_b64", masking.response_body(m, b"\xff\xfeken12345\xff", 100, 1000))
        self.assertIn("body_b64", masking.response_body(m, b"\xff" * 90 + b"SuperSecretT", 200, 1000))

    def test_binary_percent_encoded_partials_are_refused(self):
        m = masking.get_masker(["SuperSecretToken12345"])
        for raw in (b"%65cretToken12345\xff\xfe",                     # leading suffix, first byte encoded
                    b"\xff" * 90 + b"%53uperSecretT",                 # prefix at the cut, encoded
                    b"\xff" * 90 + b"SuperSecre%7",                   # cut inside an escape
                    b"\xff" * 90 + b"SuperSecre%"):
            with self.assertRaises(masking.CredentialInBody, msg=raw):
                masking.response_body(m, raw, 100, 10000)

    def test_cut_inside_an_escape_through_the_stream_scanner(self):
        m = masking.get_masker(["SuperSecretToken12345"])
        for tail in (b"SuperSecre%7", b"SuperSecre%", b"SuperSecre%74"):
            sc = masking.StreamScanner(m)
            sc.feed(b"\xff" * 50 + tail)
            self.assertIsNone(sc.finish(True), tail)
        sc = masking.StreamScanner(m)
        sc.feed(b"\xff" * 50 + b"Super%7")                      # under 8 bytes of overlap: not a hit
        self.assertIsNotNone(sc.finish(True))

    HEADS = (b"3uperSecretToken12345\xff\xfe", b"53uperSecretToken12345\xff\xfe",
             b"5" + b"".join(b"%%%02X" % c for c in b"SuperSecretToken12345"[1:]) + b"\xff")

    def test_binary_head_inside_an_escape_is_refused(self):
        m = masking.get_masker(["SuperSecretToken12345"])
        for raw in self.HEADS:
            with self.assertRaises(masking.CredentialInBody, msg=raw):
                masking.response_body(m, raw, 1000, 10000)
            sc = masking.StreamScanner(m)
            r = sc.feed(raw)
            self.assertTrue(r is None or sc.finish(False) is None, raw)

    def test_text_partials_are_masked_like_the_binary_ones(self):
        m = masking.get_masker(["SuperSecretToken12345"])
        for raw in (b"3uperSecretToken12345 x", b"53uperSecretToken12345 x", b"%75perSecretToken12345 x",
                    self.HEADS[2][:-1] + b" x"):
            body = m.body(raw, 1000)
            self.assertNotIn("uperSecret", body, raw)
            self.assertTrue(body.startswith("***"), (raw, body))
        for raw, cut in ((b"x %53uperSecre%7", 15), (b"x %53uperSecre%74", 16), (b"x %53uperSecretT", 15),
                         (b"x SuperSecre%7", 13)):
            body = m.body(raw + b" tail" * 3, cut)
            for part in ("uperSecre", "%53uper", "SuperSecre"):
                self.assertNotIn(part, body, (raw, body))
        # nothing to mask: unchanged
        self.assertEqual(m.body(b"3uper then plain text", 1000), "3uper then plain text")
        self.assertEqual(m.body(b"x %53upe%7 and more text here", 12), "x %53upe%7 a")

    def test_transfer_encoding(self):
        masking.check_encoding([("Transfer-Encoding", "chunked"), ("Transfer-Encoding", "identity")])
        masking.check_encoding([("Transfer-Encoding", "Chunked")])
        for v in ("gzip", "gzip, chunked", "compress"):
            with self.assertRaises(masking.EncodedBody):
                masking.check_encoding([("transfer-encoding", v)])

    def test_binary_percent_encoded_secret_is_refused(self):
        m = masking.get_masker(["Tok3n/Value_9999"])
        with self.assertRaises(masking.CredentialInBody):
            masking.response_body(m, b"\xff\xfe Tok3n%2FValue_9999 \xff", 100, 1000)

    def test_content_encoding(self):
        masking.check_encoding([("Content-Encoding", "identity"), ("X", "gzip")])
        masking.check_encoding([("content-type", "gzip")])
        for v in ("gzip", "GZIP", " br "):
            with self.assertRaises(masking.EncodedBody):
                masking.check_encoding([("Content-ENCODING", v)])


@unittest.skipUnless(shutil.which("cargo"), "needs a Rust toolchain")
class TextBinaryParity(unittest.TestCase):
    """The text path masks exactly when the binary path would refuse (plus the raw 4+ character partials), on
    partials planted at the head and at the cut, raw and percent-encoded, and no 8+ byte partial survives."""
    VALUES = ["SuperSecSuperSec99", "AAAAAxxxxxxxxAAAAA", "InnerSecret42", "OuterInnerSecret42Wrap",
              "Tok3n/Value_9999"]

    @staticmethod
    def enc(s, which):
        return "".join("%%%02X" % ord(ch) if which(i) else ch for i, ch in enumerate(s))

    def spellings(self, piece, head):
        n = len(piece)
        out = {piece, self.enc(piece, lambda i: True), self.enc(piece, lambda i: True).lower(),
               self.enc(piece, lambda i: i % 2 == 0), self.enc(piece, lambda i: i % 2 == 1)}
        for j in {1, 2, 3, n // 2, n - 1}:               # the first or last j characters encoded, the rest raw
            out |= {self.enc(piece, lambda i: i < j), self.enc(piece, lambda i: i >= n - j)}
        edge = (lambda i: i == 0) if head else (lambda i: i == n - 1)
        e = self.enc(piece, edge)
        out.add(e)
        if head:
            out |= {e[1:], e[2:]}                        # the body starts inside the first escape
        else:
            out |= {e[:-1], e[:-2]}                      # the cut lands inside the last escape
        return out

    def check(self, m, raw, cut):
        refuse = masking.binary_hit(m, raw, cut)
        out = m.body(raw, cut)
        plain = raw[:cut].decode()
        more = len(raw) > cut
        raw_rule = (m.mask(plain) != plain or m.mask_head(plain) != plain
                    or (more and m.mask_tail(plain) != plain))
        # what the binary path refuses for in the part that is shown (a form wholly past the cut is never shown)
        shown = (m.hit_in_bytes(raw[:cut]) or masking.starts_in_form_dec(m._bforms, raw.lower())
                 or (more and masking.ends_in_form_dec(m._bforms, raw[:cut].lower())))
        if shown:
            self.assertNotEqual(out, plain, raw)
        if refuse:
            for seg in out.replace(masking.MARK, "\0").encode().split(b"\0"):
                low = seg.lower()
                self.assertFalse(m.hit_in_bytes(seg), (raw, cut, out))
                self.assertFalse(masking.starts_in_form_dec(m._bforms, low), (raw, cut, out))
                self.assertFalse(masking.ends_in_form_dec(m._bforms, low), (raw, cut, out))
        elif not raw_rule:
            self.assertEqual(out, plain, (raw, cut))
        self.assertLessEqual(len(out.encode()), cut)
        return refuse

    def test_planted_partials_brute_force(self):
        m = masking.Masker(self.VALUES)
        hits = total = 0
        for v in self.VALUES:
            for k in range(1, len(v)):
                for sp in self.spellings(v[-k:], head=True):
                    for rest in (" filler words here", " filler" + " more" * 30):
                        raw = (sp + rest).encode()
                        hits += self.check(m, raw, 1000)
                        total += 1
                for sp in self.spellings(v[:k], head=False):
                    lead = "lead words " + sp
                    for margin in (" tail tail tail", v[k:] + " tail", self.enc(v[k:], lambda i: True) + " tail"):
                        raw = (lead + margin).encode()
                        hits += self.check(m, raw, len(lead))
                        total += 1
        self.assertGreater(hits, total // 3)             # the planted partials do reach the rules

    def test_the_review_reproductions(self):
        m = masking.Masker(["SuperSecSuperSec99"])
        self.assertEqual(m.body(b"x %53uperSecSupe tail tail tail", 16), "***")
        m = masking.Masker(["AAAAAxxxxxxxxAAAAA"])
        self.assertEqual(m.body(b"AAAA%78xxxxxxxAAAAA rest", 1000), "***")
        # a full form of one value inside the edge partial of another does not hide the partial
        m = masking.Masker(["InnerSecret42", "OuterInnerSecret42Wrap"])
        self.assertEqual(m.body(b"lead %4Futer" + b"InnerSecret42" + b"W tail tail", 26), "***")

    def test_ordinary_text_is_unchanged(self):
        m = masking.Masker(self.VALUES)
        for t in (b"53 cats", b"3 things about tokens", b"deadbeefcafe", b"%20 and %41 escapes"):
            self.assertEqual(m.body(t, 1000), t.decode())
            self.assertEqual(m.body(t + b" and then more text", len(t)), t.decode())

    def test_window_placed_on_the_original_characters(self):
        m = masking.Masker(["SuperSecretToken12345"])
        # the head partial is masked, a later full form is masked, the text between is kept
        pad = b" " * m._partial_window()
        out = m.body(b"%65cretToken12345" + pad + b"keep this SuperSecretToken12345 end", 1000)
        self.assertTrue(out.startswith("***"), out)
        self.assertIn("keep this *** end", out)
        # escapes outside a masked span keep their spelling
        self.assertEqual(m.body(b"a%20b %53uperSecretToken12345 c%41", 1000), "a%20b *** c%41")

    def test_a_length_changing_lowercase_does_not_switch_off_case_matching(self):
        m = masking.Masker(["SuperSecretToken12345"])
        for raw in ("\u0130 sUpErSeCrEtToKeN12345 end", "\u0130 %73UpErSeCrEtToKeN12345 end"):
            b = raw.encode()
            self.assertTrue(masking.binary_hit(m, b, 1000))
            self.assertEqual(m.body(b, 1000), "\u0130 *** end", raw)
        self.assertEqual(m.mask("\u0130 sUpErSeCrEtToKeN12345 end"), "\u0130 *** end")
        self.assertEqual(m.mask("\u0130 %73UpErSeCrEtToKeN12345 end"), "\u0130 *** end")

    def test_decode_map_matches_unquote(self):
        import random
        import urllib.parse
        rnd = random.Random(3)
        parts = ["%", "%4", "%41", "%c3", "%C3%A9", "%e2%82", "%ac", "a", "\u00e9", "%ff", "%zz", "%%41", "\u20ac"]
        for _ in range(5000):
            t = "".join(rnd.choice(parts) for _ in range(rnd.randint(0, 10)))
            d, origin = masking._unquote_map(t)
            self.assertEqual(d, urllib.parse.unquote(t))
            pos = 0
            for i in range(len(d)):
                a, b = origin(i)
                self.assertTrue(pos <= a < b <= len(t), (t, i))
                pos = a


class RustCli(ts.SBase):
    binary = None

    @classmethod
    def setUpClass(cls):
        super().setUpClass()
        r = subprocess.run(["cargo", "build", "-q", "-p", "asb-cli"], cwd=ROOT, capture_output=True, text=True)
        if r.returncode:
            raise unittest.SkipTest("cargo build failed: " + r.stderr[-300:])
        cls.binary = os.path.join(ROOT, "target", "debug", "asb")

    def setUp(self):
        p = mock.patch.object(ts, "Unifi", BinUnifi)
        p.start()
        self.addCleanup(p.stop)
        super().setUp()
        self.broker.cfg["secrets"]["unifi"]["approval"] = "allow"

    def asb(self, path):
        env = {"PATH": os.environ["PATH"], "HOME": tempfile.mkdtemp(), "SECRET_BROKER_URL": self.base,
               "SECRET_BROKER_KEY": ts.KEY}
        return subprocess.run([self.binary, "http", "unifi", "GET", self.url(path)], env=env, capture_output=True,
                              timeout=60)

    def test_cli_writes_raw_bytes_and_warns(self):
        p = self.asb("/jpeg")
        self.assertEqual((p.returncode, p.stdout), (0, JPEG), p.stderr)
        self.assertNotIn(b"truncated", p.stderr)
        p = self.asb("/text")
        self.assertEqual(p.stdout, TEXT[:1_000_000])
        self.assertIn(b"asb: response truncated at the broker's 1000000-byte cap; use -o FILE for the whole body",
                      p.stderr)


class _BinaryAnswer(http.server.BaseHTTPRequestHandler):
    """A broker that approves at once and answers with a binary (body_b64-only) http result."""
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
        self.rfile.read(int(self.headers.get("Content-Length") or 0))
        self._json(202, {"id": "req-bin-1", "status": "approved", "expires_in": 60})

    def do_GET(self):
        http_result = {"status": self.server.status, "headers": {}, "body_b64": base64.b64encode(JPEG).decode(),
                       "truncated": False, "body_bytes": len(JPEG)}
        self._json(200, {"status": "approved", "http": http_result})


class DeprecatedPythonClient(unittest.TestCase):
    def run_client(self, status):
        srv = http.server.ThreadingHTTPServer(("127.0.0.1", 0), _BinaryAnswer)
        srv.daemon_threads, srv.status = True, status
        threading.Thread(target=srv.serve_forever, daemon=True).start()
        self.addCleanup(srv.server_close)
        self.addCleanup(srv.shutdown)
        env = {"PATH": os.environ["PATH"], "HOME": tempfile.mkdtemp(),
               "SECRET_BROKER_URL": f"http://127.0.0.1:{srv.server_address[1]}", "SECRET_BROKER_KEY": "asbc1_FAKE"}
        # the Python client itself, also when tools/run_tests_against_rust_cli.py has put a shim at client/asb
        script = os.path.join(ROOT, "client", "asb_python")
        if not os.path.exists(script):
            script = os.path.join(ROOT, "client", "asb")
        return subprocess.run([sys.executable, script, "http", "unifi", "GET", "https://example.test/jpeg"],
                              env=env, capture_output=True, timeout=60)

    def test_a_binary_response_is_not_shown_and_says_why(self):
        for status, code in ((200, 0), (404, 22)):
            p = self.run_client(status)
            self.assertEqual(p.returncode, code, p.stderr)
            self.assertEqual(p.stdout, b"")
            self.assertIn(b"asb: binary response not shown (this Python client is deprecated; use the Rust asb)",
                          p.stderr)
            self.assertNotIn(b"Traceback", p.stderr)


if __name__ == "__main__":
    unittest.main()
