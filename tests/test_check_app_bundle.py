"""tools/check_app_bundle.py: a built approver app must carry its app icon and menu bar icon."""
import copy
import json
import os
import plistlib
import struct
import subprocess
import sys
import tempfile
import unittest

sys.path.insert(0, os.path.join(os.path.dirname(os.path.abspath(__file__)), ".."))
from tools import check_app_bundle as C  # noqa: E402

TOOL = os.path.join(os.path.dirname(os.path.abspath(__file__)), "..", "tools", "check_app_bundle.py")


def png_header(px):
    """Enough of a PNG for the icns check: signature and IHDR with the width and height."""
    return b"\x89PNG\r\n\x1a\n" + struct.pack(">I4sII", 13, b"IHDR", px, px) + b"\x08\x06\x00\x00\x00"


def icns(*entries):
    body = b"".join(struct.pack(">4sI", t, 8 + len(d)) + d for t, d in entries)
    return b"icns" + struct.pack(">I", 8 + len(body)) + body


# Shaped like `assetutil --info Assets.car` from a release build (header first, then one entry per rendition).
CATALOG = [{"AssetStorageVersion": "Xcode 26.5", "Platform": "macosx"}] + [
    {"AssetType": "Icon Image", "Name": "AppIcon", "PixelWidth": px, "PixelHeight": px}
    for px in (16, 32, 32, 64, 128, 256, 256, 512, 512, 1024)
] + [
    {"AssetType": "Image", "Name": "MenuBarIcon", "PixelWidth": px, "PixelHeight": px, "Template Mode": "template"}
    for px in (18, 36)
]


class Bundle:
    """A minimal ASBApprover.app in a temporary directory, complete unless a test breaks it."""

    def __init__(self, tmp):
        self.app = os.path.join(tmp, "ASBApprover.app")
        self.res = os.path.join(self.app, "Contents", "Resources")
        os.makedirs(self.res)
        self.plist({"CFBundleIconFile": "AppIcon", "CFBundleIconName": "AppIcon"})
        self.write("AppIcon.icns", icns((b"ic07", png_header(128)), (b"ic13", png_header(256))))
        self.write("Assets.car", b"BOMStore")

    def plist(self, d):
        with open(os.path.join(self.app, "Contents", "Info.plist"), "wb") as f:
            plistlib.dump(d, f)

    def write(self, name, data):
        with open(os.path.join(self.res, name), "wb") as f:
            f.write(data)


class Check(unittest.TestCase):
    def setUp(self):
        self._tmp = tempfile.TemporaryDirectory()
        self.b = Bundle(self._tmp.name)

    def tearDown(self):
        self._tmp.cleanup()

    def problems(self, catalog=CATALOG):
        return C.check(self.b.app, catalog)[0]

    def test_a_complete_bundle_passes(self):
        self.assertEqual(self.problems(), [])

    def test_info_plist_must_name_the_icon_both_ways(self):
        self.b.plist({"CFBundleIconName": "AppIcon"})
        self.assertEqual(self.problems(), ["Info.plist: CFBundleIconFile is None, expected 'AppIcon'"])

    def test_a_missing_or_empty_icns_fails(self):
        os.remove(os.path.join(self.b.res, "AppIcon.icns"))
        self.assertEqual(self.problems(), ["Resources/AppIcon.icns is missing"])
        self.b.write("AppIcon.icns", icns((b"ic04", b"\0" * 64)))
        self.assertEqual(self.problems(), ["Resources/AppIcon.icns has no PNG images"])
        self.b.write("AppIcon.icns", b"not an icon")
        self.assertEqual(self.problems(), ["Resources/AppIcon.icns: not an icns file"])

    def test_a_missing_asset_catalog_fails(self):
        os.remove(os.path.join(self.b.res, "Assets.car"))
        self.assertEqual(self.problems(), ["Resources/Assets.car is missing"])

    def test_the_catalog_needs_the_app_icon_up_to_1024_px(self):
        self.assertEqual(self.problems([e for e in CATALOG if e.get("Name") != "AppIcon"]),
                         ["Assets.car has no AppIcon"])
        small = [e for e in CATALOG if e.get("PixelWidth") != 1024]
        self.assertEqual(self.problems(small), ["Assets.car: AppIcon is at most 512 px, expected 1024"])

    def test_the_catalog_needs_the_menu_bar_template_at_both_scales(self):
        self.assertEqual(self.problems([e for e in CATALOG if e.get("Name") != "MenuBarIcon"]),
                         ["Assets.car has no MenuBarIcon"])
        one_x = [e for e in CATALOG if e.get("PixelWidth") != 36]
        self.assertEqual(self.problems(one_x), ["Assets.car: MenuBarIcon lacks the [36] px image(s)"])
        plain = copy.deepcopy(CATALOG)
        for e in plain:
            e.pop("Template Mode", None)
        self.assertEqual(self.problems(plain), ["Assets.car: MenuBarIcon is not a template image"])


class Cli(unittest.TestCase):
    def test_exit_status(self):
        with tempfile.TemporaryDirectory() as tmp:
            b = Bundle(tmp)
            catalog = os.path.join(tmp, "catalog.json")
            with open(catalog, "w") as f:
                json.dump(CATALOG, f)
            ok = subprocess.run([sys.executable, TOOL, b.app, "--assetutil-json", catalog],
                                capture_output=True, text=True, check=False)
            self.assertEqual(ok.returncode, 0, ok.stderr)
            os.remove(os.path.join(b.res, "Assets.car"))
            bad = subprocess.run([sys.executable, TOOL, b.app, "--assetutil-json", catalog],
                                 capture_output=True, text=True, check=False)
            self.assertEqual(bad.returncode, 1)
            self.assertIn("Assets.car is missing", bad.stderr)


if __name__ == "__main__":
    unittest.main()
