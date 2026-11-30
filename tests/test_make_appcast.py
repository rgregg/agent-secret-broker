"""tools/make_appcast.py: the Sparkle appcast a tagged release publishes for the approver app."""
import os
import subprocess
import sys
import unittest
import xml.etree.ElementTree as ET

sys.path.insert(0, os.path.join(os.path.dirname(os.path.abspath(__file__)), ".."))
from tools import make_appcast as M  # noqa: E402

SPARKLE = "{http://www.andymatuschak.org/xml-namespaces/sparkle}"
SIG = "AAECAwQFBgcICQoLDA0ODxAREhMUFRYXGBkaGxwdHh8gISIjJCUmJygpKissLS4vMDEyMzQ1Njc4OTo7PD0+Pw=="   # 64 bytes, like an EdDSA signature
SIGN_UPDATE_OUT = f'sparkle:edSignature="{SIG}" length="123456"\n'


def render(**kw):
    args = dict(tag="v0.6.0", build="42", repo="rgregg/agent-secret-broker", signed=SIGN_UPDATE_OUT,
                pub_date="Sun, 29 Nov 2026 12:00:00 +0000")
    args.update(kw)
    return M.render(**args)


class Render(unittest.TestCase):
    def test_one_item_with_everything_sparkle_needs(self):
        root = ET.fromstring(render())
        (item,) = root.findall("./channel/item")
        self.assertEqual(item.findtext("title"), "Version 0.6.0")
        self.assertEqual(item.findtext(f"{SPARKLE}version"), "42")
        self.assertEqual(item.findtext(f"{SPARKLE}shortVersionString"), "0.6.0")
        self.assertEqual(item.findtext(f"{SPARKLE}minimumSystemVersion"), "14.0")
        self.assertEqual(item.findtext("pubDate"), "Sun, 29 Nov 2026 12:00:00 +0000")
        self.assertEqual(item.findtext(f"{SPARKLE}releaseNotesLink"),
                         "https://github.com/rgregg/agent-secret-broker/releases/tag/v0.6.0")
        enc = item.find("enclosure")
        self.assertEqual(enc.get("url"),
                         "https://github.com/rgregg/agent-secret-broker/releases/download/v0.6.0/ASBApprover-macos.zip")
        self.assertEqual(enc.get("length"), "123456")
        self.assertEqual(enc.get("type"), "application/octet-stream")
        self.assertEqual(enc.get(f"{SPARKLE}edSignature"), SIG)

    def test_prerelease_tags_are_accepted(self):
        item = ET.fromstring(render(tag="v1.2.3-rc.1")).find("./channel/item")
        self.assertEqual(item.findtext(f"{SPARKLE}shortVersionString"), "1.2.3-rc.1")

    def test_bad_inputs_are_refused(self):
        bad = [dict(tag="0.6.0"), dict(tag="v0.6"), dict(tag="v0.6.0<x>"),
               dict(build="0"), dict(build="4a"), dict(build=""),
               dict(repo="rgregg/agent secret"), dict(repo="../x"),
               dict(signed=""), dict(signed='sparkle:edSignature="not base64!" length="1"'),
               dict(signed=f'sparkle:edSignature="{SIG}" length="0"'),
               dict(signed='sparkle:edSignature="AAAA" length="12"'),          # not 64 bytes
               dict(signed=f'sparkle:edSignature="{SIG}"'),
               dict(signed=f'sparkle:edSignature="{SIG}" length="12" sparkle:edSignature="{SIG}"')]
        for kw in bad:
            with self.subTest(kw=kw), self.assertRaises(ValueError):
                render(**kw)


class Cli(unittest.TestCase):
    def test_writes_the_feed_from_sign_update_output_on_stdin(self):
        tool = os.path.join(os.path.dirname(os.path.abspath(__file__)), "..", "tools", "make_appcast.py")
        out = subprocess.run([sys.executable, tool, "--tag", "v0.6.0", "--build", "42",
                              "--repo", "rgregg/agent-secret-broker"],
                             input=SIGN_UPDATE_OUT, capture_output=True, text=True, check=True).stdout
        item = ET.fromstring(out).find("./channel/item")
        self.assertEqual(item.find("enclosure").get(f"{SPARKLE}edSignature"), SIG)

    def test_bad_input_exits_nonzero_without_output(self):
        tool = os.path.join(os.path.dirname(os.path.abspath(__file__)), "..", "tools", "make_appcast.py")
        r = subprocess.run([sys.executable, tool, "--tag", "v0.6.0", "--build", "42",
                            "--repo", "rgregg/agent-secret-broker"],
                           input="garbage", capture_output=True, text=True)
        self.assertNotEqual(r.returncode, 0)
        self.assertEqual(r.stdout, "")


if __name__ == "__main__":
    unittest.main()
