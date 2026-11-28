"""The one masker: 8-byte minimum, case-folded and percent-decoded matching for every connection method."""
import os
import sys
import unittest

sys.path.insert(0, os.path.dirname(os.path.dirname(os.path.abspath(__file__))))
from secret_broker.masking import get_masker, Masker  # noqa: E402


class MaskerRules(unittest.TestCase):
    def test_seven_byte_secret_not_masked_eight_is(self):
        self.assertEqual(get_masker(["abcdefg"]).mask("x abcdefg y"), "x abcdefg y")
        self.assertEqual(get_masker(["abcdefgh"]).mask("x abcdefgh y"), "x *** y")

    def test_mixed_case_echo_masked_in_any_text(self):
        self.assertEqual(get_masker(["Tok3nValue99"]).mask("tOK3NvALUE99"), "***")

    def test_partly_percent_encoded_echo_masked(self):
        self.assertNotIn("Tok3n", get_masker(["Tok3n/Value"]).mask("Tok3n%2FValue"))

    def test_forms_lower_is_every_form_lowercased_utf8(self):
        m = get_masker(["Tok3nValue99"])
        self.assertIn(b"tok3nvalue99", m.forms_lower)
        self.assertTrue(all(f == f.lower() for f in m.forms_lower))
        self.assertEqual(len(m.forms_lower), len(set(m.forms_lower)))

    def test_case_folded_prefix_is_held_back_at_a_stream_tail(self):
        m = get_masker(["Tok3nValue99"])
        self.assertGreater(m.tail_prefix_len_ci("abc TOK3NVAL", 1), 0)
        self.assertEqual(m.tail_prefix_len_ci("abc xyz", 1), 0)

    def test_short_lines_of_a_multiline_value_are_not_masked(self):
        m = get_masker(["-----BEGIN KEY-----\nabc\nlongenoughline1\n-----END KEY-----"])
        self.assertEqual(m.mask("abc"), "abc")
        self.assertEqual(m.mask("longenoughline1"), "***")


if __name__ == "__main__":
    unittest.main()
