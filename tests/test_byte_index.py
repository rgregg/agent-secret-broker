"""The byte search behind hit_in_bytes and StreamScanner: the aligned byte-group index finds exactly what one
`find` per form finds, and decoding only around `%XX` escapes finds exactly what decoding the whole buffer does."""
import os
import random
import secrets
import unittest
import urllib.parse
from unittest import mock

from secret_broker import masking


def direct_hit(m, buf):
    """The reference: every form searched for in the whole buffer, and in the whole decoded buffer."""
    low = buf.lower()
    if any(low.find(f) >= 0 for f in m._bforms):
        return True
    dec = urllib.parse.unquote_to_bytes(buf).lower()
    return any(dec.find(f) >= 0 for f in m._bforms)


def built(values):
    m = masking.Masker(values)
    idx = m.byte_index
    assert idx.can_build, "needs more than DIRECT_MAX forms"
    idx._build()
    return m


class Index(unittest.TestCase):
    def setUp(self):
        rng = random.Random(5)
        self.values = [secrets.token_urlsafe(rng.randint(6, 24)) for _ in range(8)] + ["abcd1234", "Zz9-Zz9-Zz"]
        self.m = built(self.values)

    def test_every_form_is_found_at_every_offset_and_buffer_length(self):
        for f in self.m._bforms:
            for lead in range(9):
                for trail in range(9):
                    buf = b"\x00" * lead + f + b"\x01" * trail
                    self.assertTrue(self.m.hit_in_bytes(buf), (f, lead, trail))
                    self.assertTrue(self.m.hit_in_bytes(buf.upper()), (f, lead, trail))

    def test_short_values_use_the_four_byte_groups(self):
        self.assertIn(b"abcd1234", self.m.byte_index.mid.at[int.from_bytes(b"abcd", __import__("sys").byteorder)])
        self.assertTrue(self.m.hit_in_bytes(os.urandom(999) + b"ABCD1234" + os.urandom(5)))

    def test_a_form_missing_one_byte_agrees_with_one_find_per_form(self):
        # (not simply "no hit": a form less a byte can still hold another form, e.g. base64 at another alignment)
        misses = 0
        for f in self.m._bforms:
            for buf in (b"\x00" * 3 + f[1:] + b"\x00", b"\x00" * 5 + f[:-1] + b"\x00"):
                self.assertEqual(self.m.hit_in_bytes(buf), direct_hit(self.m, buf), f)
                misses += not direct_hit(self.m, buf)
        self.assertGreater(misses, len(self.m._bforms))     # most really are misses: the check has teeth

    def test_random_buffers_agree_with_one_find_per_form(self):
        rng = random.Random(9)
        forms = self.m._bforms
        for _ in range(400):
            parts = []
            for _ in range(rng.randint(1, 6)):
                r = rng.random()
                if r < .4:
                    parts.append(os.urandom(rng.randint(0, 2000)))
                elif r < .6:
                    f = rng.choice(forms)
                    parts.append(f[rng.randint(1, len(f) - 1):] if rng.random() < .5 else f)
                else:
                    parts.append(bytes(rng.choice(b"%0123456789abcdefABCDEF") for _ in range(rng.randint(1, 30))))
            buf = b"".join(parts)
            self.assertEqual(self.m.hit_in_bytes(buf), direct_hit(self.m, buf), buf[:80])


class EscapeWindows(unittest.TestCase):
    def setUp(self):
        self.m = built([secrets.token_urlsafe(18) for _ in range(6)])
        self.v = self.m._bforms[0]

    def enc(self, b, upper=True):
        return "".join(("%%%02X" if upper else "%%%02x") % c for c in b).encode()

    def test_a_fully_encoded_secret_deep_in_binary_is_found(self):
        for upper in (True, False):
            buf = os.urandom(20000).replace(b"%", b"!") + self.enc(self.v, upper) + os.urandom(3000).replace(b"%", b"!")
            self.assertTrue(self.m.hit_in_bytes(buf))

    def test_a_partly_encoded_secret_is_found(self):
        v = self.v
        buf = os.urandom(5000).replace(b"%", b"!") + v[:5] + self.enc(v[5:6]) + v[6:] + b"tail"
        self.assertTrue(self.m.hit_in_bytes(buf))

    def test_window_edges_never_split_an_escape(self):
        buf = b"x" * 10 + b"%41%42" + b"y" * 100 + b"%4" + b"1" + b"%%41"
        for reach in range(0, 20):
            for st, en in masking._escape_windows(buf, reach):
                for edge in (st, en):
                    for back in (1, 2):
                        self.assertFalse(edge >= back and masking._ESCAPE.match(buf, edge - back)
                                         and edge - back + 3 > edge, (reach, st, en))

    def test_no_escape_means_no_decoding(self):
        self.assertEqual(masking._escape_windows(b"100% sure, %zz and %4", 30), [])


class WhenTheIndexIsBuilt(unittest.TestCase):
    def test_small_buffers_never_build_it(self):
        m = masking.Masker([secrets.token_urlsafe(20) for _ in range(6)])
        for _ in range(10):
            m.hit_in_bytes(os.urandom(4096))
        self.assertIsNone(m.byte_index.short)

    def test_a_long_scan_builds_it_and_still_finds_the_secret(self):
        vals = [secrets.token_urlsafe(20) for _ in range(6)]
        m = masking.Masker(vals)
        sc = masking.StreamScanner(m)
        for _ in range(8):
            self.assertIsNotNone(sc.feed(os.urandom(65536).replace(b"%", b"!")))
        self.assertIsNotNone(m.byte_index.short)
        self.assertIsNone(sc.feed(b"..." + vals[3].encode() + b"..."))

    def test_one_value_never_builds_it(self):
        m = masking.Masker([secrets.token_urlsafe(20)])
        self.assertFalse(m.byte_index.can_build)

    def test_too_many_groups_falls_back_to_plain_search(self):
        vals = [secrets.token_urlsafe(20) for _ in range(6)]
        with mock.patch.object(masking, "INDEX_MAX_GRAMS", 10):
            m = masking.Masker(vals)
            self.assertFalse(m.byte_index.can_build)
        self.assertTrue(m.hit_in_bytes(os.urandom(300) + vals[2].encode().upper()))


if __name__ == "__main__":
    unittest.main()
