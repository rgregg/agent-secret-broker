"""Masking memory and CPU stay a small multiple of the text, whatever its percent escapes: the decoded-span map is
compact (segments, not a tuple per character) and gives exactly the ranges a byte-by-byte decoder walk gives."""
import codecs
import os
import random
import sys
import time
import tracemalloc
import unittest
import urllib.parse

sys.path.insert(0, os.path.dirname(os.path.dirname(os.path.abspath(__file__))))
from secret_broker import masking, wssessions as W  # noqa: E402

SEC = "Zq7-Lm2pVx9-Rt4kWc8-Hy3J"
MB = 1 << 20


def reference_map(text):
    """The per-character walk the compact map replaced (kept here as the oracle)."""
    out, ranges, pos = [], [], 0
    for m in masking._ESC_RUN.finditer(text):
        for i in range(pos, m.start()):
            out.append(text[i])
            ranges.append((i, i + 1))
        dec = codecs.getincrementaldecoder("utf-8")("replace")
        start = None
        for i in range(m.start(), m.end(), 3):
            if start is None:
                start = i
            got = dec.decode(bytes((int(text[i + 1:i + 3], 16),)))
            for ch in got:
                out.append(ch)
                ranges.append((start, i + 3))
            if got:
                start = None
        for ch in dec.decode(b"", final=True):
            out.append(ch)
            ranges.append((start if start is not None else m.end() - 3, m.end()))
        pos = m.end()
    for i in range(pos, len(text)):
        out.append(text[i])
        ranges.append((i, i + 1))
    return "".join(out), ranges


PIECES = ["%41", "%e2", "%82", "%ac", "%E2%82%AC", "%ff", "%c3%a9", "%F0%9F%98%80", "%f0", "%9f", "%", "%4", "a",
          "€", "%25", "%80", "%c0%af", "%ed%a0%80", "%c2%80", "%df%bf", "%e0%a0%80", "%f4%8f%bf%bf", "%f4%90%80%80",
          "%e0%80", "%c1%bf", "%f5", "x%2", "\ud800", "%20", "%7F%80"]


def peak(fn):
    tracemalloc.start()
    try:
        t0 = time.perf_counter()
        fn()
        return tracemalloc.get_traced_memory()[1], time.perf_counter() - t0
    finally:
        tracemalloc.stop()


class CompactMapIsExact(unittest.TestCase):
    def test_same_text_and_ranges_as_the_per_character_walk_and_unquote(self):
        rnd = random.Random(20261128)
        for _ in range(4000):
            t = "".join(rnd.choice(PIECES) for _ in range(rnd.randint(0, 14)))
            dec, origin = masking._unquote_map(t)
            ref, ranges = reference_map(t)
            self.assertEqual(dec, ref, t)
            self.assertEqual(dec, urllib.parse.unquote(t), t)
            self.assertEqual(masking.unquote(t), urllib.parse.unquote(t), t)
            self.assertEqual([origin(i) for i in range(len(dec))], ranges, t)


class MemoryCeilings(unittest.TestCase):
    def test_a_1mb_percent_dense_text_body_stays_small(self):
        # Before the compact map this peaked at ~87 MB (a tuple per decoded character); the pre-branch masker,
        # which had no percent-decoded span mapping, peaked at 4.0 MB. 12 MB is 3x that and ~4x what it now takes.
        m = masking.Masker([SEC])
        raw = b"%41" * (MB // 3 + 1000)
        p, _ = peak(lambda: m.body(raw, MB))
        self.assertLess(p, 12 * MB)
        p, _ = peak(lambda: masking.response_body(m, raw, MB, MB + m.margin))
        self.assertLess(p, 12 * MB)

    def test_a_1mb_url_escaped_text_body_stays_small(self):
        m = masking.Masker([SEC])
        raw = (b'{"u": "https://ex.com/a%20b?q=x%2Fy", "d": "lorem ipsum dolor"}, ' * 20000)[:MB + 1000]
        p, _ = peak(lambda: m.body(raw, MB))
        self.assertLess(p, 12 * MB)

    def _session(self):
        s = W.WsSession.__new__(W.WsSession)
        s.masker = masking.Masker([SEC])
        s.hold = ""
        s.guard = masking.FrameGuard(s.masker)
        s.withheld = []
        s.on_withheld = s.withheld.append
        return s

    def test_a_4mb_websocket_text_frame_stays_small_and_quick(self):
        # Before: ~390 MB and 11-27 s for a 4 MB %41 frame (the container limit is 256 MB). A 4 MB plain-text
        # frame already peaks at ~17 MB (copies of the text for case folding and JSON detection); 48 MB leaves room
        # for the decoded copy and the map. The time is measured untraced; under tracemalloc it is slower.
        for label, head in (("plain", None), ("after a split secret", SEC.encode()[:12])):
            s = self._session()
            if head:
                s._receive(("binary", len(head), head))
                text = SEC[12:] + "%41" * (4 * MB // 3)
            else:
                text = "%41" * (4 * MB // 3)
            t0 = time.perf_counter()
            got = s._receive(("text", text))
            dt = time.perf_counter() - t0
            self.assertLess(dt, 5.0, label)
            self.assertNotIn(SEC[12:], got[0][0]["data"], label)
            s = self._session()
            if head:
                s._receive(("binary", len(head), head))
            p, _ = peak(lambda: s._receive(("text", text)))
            self.assertLess(p, 48 * MB, label)

    def test_mask_head_window_walks_only_the_partial_window(self):
        m = masking.Masker([SEC])
        text = "%41" * (4 * MB // 3) + SEC[:10]
        p, _ = peak(lambda: m.mask_head_window(text, m._partial_window()))
        self.assertLess(p, 48 * MB)


if __name__ == "__main__":
    unittest.main()
