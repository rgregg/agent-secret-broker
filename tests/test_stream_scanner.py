"""Byte scanning (Masker.hit_in_bytes) and the chunked StreamScanner."""
import base64
import os
import random
import sys
import unittest

sys.path.insert(0, os.path.dirname(os.path.dirname(os.path.abspath(__file__))))
from secret_broker.masking import Masker, StreamScanner, get_masker  # noqa: E402

SECRET = "S3cretValue_1234"


def run(masker, body, size, cut=False):
    """Feed `body` in `size`-byte chunks; (emitted bytes, hit?)."""
    sc, out = StreamScanner(masker), []
    for i in range(0, len(body), size):
        r = sc.feed(body[i:i + size])
        if r is None:
            return b"".join(out), True
        out.append(r)
    r = sc.finish(cut)
    if r is None:
        return b"".join(out), True
    out.append(r)
    return b"".join(out), False


class PercentTests(unittest.TestCase):
    SECRET = "Tok3n/Value_9999"

    def test_percent_encoded_form_is_a_hit_in_bytes_and_stream(self):
        m = get_masker([self.SECRET])
        enc = b"Tok3n%2FValue_9999"
        self.assertTrue(m.hit_in_bytes(b"\xff" + enc + b"\xfe"))
        self.assertTrue(m.hit_in_bytes(b"\xff" + enc.replace(b"%2F", b"%2f")))
        self.assertFalse(m.hit_in_bytes(b"\xff Tok3n%2FValue_9998 %"))

    def test_encoded_form_straddling_chunks_aborts_and_clean_bytes_stay_original(self):
        m = get_masker([self.SECRET])
        full = b"".join(b"%%%02X" % c for c in self.SECRET.encode())     # every byte encoded: 3x
        for off in range(0, 60, 3):
            for size in (1, 5, 17):
                out, hit = run(m, b"." * off + full + b"." * 200, size)
                self.assertTrue(hit, (off, size))
                self.assertNotIn(b"%54%6F", out.upper())
        clean = b"%41%42 and %ZZ %" * 500 + b"\xff"
        self.assertEqual(run(m, clean, 7), (clean, False))             # emitted bytes are the original ones


class ScannerTests(unittest.TestCase):
    def test_clean_stream_round_trips(self):
        m = get_masker([SECRET])
        body = random.Random(1).randbytes(3 * 1024 * 1024)
        for size in (7, 4096, 65536):
            self.assertEqual(run(m, body, size), (body, False), size)
        small = body[:200_000]          # 1-byte chunks: smaller body to keep the test quick
        self.assertEqual(run(m, small, 1), (small, False))

    def test_hit_at_every_offset_across_boundary(self):
        m = get_masker([SECRET])
        raw = SECRET.encode()
        spellings = [raw, raw.upper(), raw.lower(), base64.b64encode(raw), raw.hex().encode(), raw.hex().upper().encode()]
        for form in spellings:
            for off in range(0, 81):
                body = b"." * off + form + b"." * 200
                out, hit = run(m, body, 64)
                self.assertTrue(hit, (form, off))
                self.assertNotIn(form[:8].lower(), out.lower(), (form, off))

    def test_suffix_at_start_and_prefix_at_cut_end(self):
        m = get_masker([SECRET])
        raw = SECRET.encode()
        for size in (1, 5, 64):
            self.assertTrue(run(m, raw[-10:] + b" rest of the body", size)[1], size)
            self.assertTrue(run(m, b"body " + raw[:10], size, cut=True)[1], size)
            self.assertEqual(run(m, b"body " + raw[:10], size, cut=False), (b"body " + raw[:10], False), size)
        self.assertFalse(run(m, raw[-7:] + b" rest", 64)[1])            # under 8 bytes: not a partial match
        self.assertFalse(run(m, b"body " + raw[:7], 64, cut=True)[1])

    def test_after_a_hit_every_call_returns_none(self):
        sc = StreamScanner(get_masker([SECRET]))
        self.assertIsNone(sc.feed(b"xx" + SECRET.encode()))
        self.assertIsNone(sc.feed(b"clean"))
        self.assertIsNone(sc.finish(False))

    def test_no_forms_passes_everything_through(self):
        self.assertEqual(run(get_masker([]), b"abc" * 100, 7), (b"abc" * 100, False))

    def test_non_ascii_form(self):
        m = get_masker(["Pässwörd-Ünï-123"])
        body = "x Pässwörd-Ünï-123 y".encode()
        self.assertTrue(m.hit_in_bytes(body))
        self.assertTrue(run(m, body, 3)[1])

    def test_over_budget_masker_refuses_everything(self):
        m = Masker([f"value-number-{i:05d}" for i in range(100000)])
        self.assertTrue(m.over_budget)
        self.assertTrue(m.hit_in_bytes(b""))
        self.assertTrue(m.hit_in_bytes(b"harmless"))
        sc = StreamScanner(m)
        self.assertIsNone(sc.feed(b"harmless"))
        self.assertIsNone(StreamScanner(m).finish(False))

    def test_hit_in_bytes_ignores_short_values(self):
        m = get_masker(["abcdefg"])
        self.assertFalse(m.hit_in_bytes(b"xx abcdefg yy"))
        self.assertTrue(get_masker(["abcdefgh"]).hit_in_bytes(b"xx ABCDEFGH yy"))

    def test_hit_in_bytes_forms(self):
        m = get_masker([SECRET])
        raw = SECRET.encode()
        for b in (raw, raw.upper(), base64.b64encode(raw), raw.hex().encode()):
            self.assertTrue(m.hit_in_bytes(b"\x00\xff" + b + b"\x00"))
        self.assertFalse(m.hit_in_bytes(b"\x00\xffnothing here"))


if __name__ == "__main__":
    unittest.main()
