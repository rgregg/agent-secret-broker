#!/usr/bin/env python3
"""Check that a built ASBApprover.app carries its icons, so a release can never ship without them.

usage: check_app_bundle.py ASBApprover.app [--assetutil-json FILE]

The macos workflow runs it on the app inside the zip it is about to upload. It fails (exit 1, one line per
problem) unless:
  - Info.plist names the icon both ways: CFBundleIconFile and CFBundleIconName are AppIcon;
  - Contents/Resources/AppIcon.icns is an icns file with at least one PNG image in it (the Finder's fallback);
  - Contents/Resources/Assets.car holds the AppIcon set up to 1024 px (Finder, Launchpad and the
    notification banners) and the MenuBarIcon template image at 18 and 36 px (the menu bar item).

Assets.car is read with `assetutil --info` (macOS only). On another system pass the JSON it printed with
--assetutil-json; with neither, the Assets.car contents are not checked and a note says so.
"""
import argparse
import json
import os
import plistlib
import shutil
import struct
import subprocess
import sys

ICON = "AppIcon"
MENU_BAR = "MenuBarIcon"
APP_ICON_MIN_PX = 1024          # icon_512x512@2x
MENU_BAR_PX = {18, 36}           # 18 pt at 1x and 2x


def check_info_plist(app):
    problems = []
    path = os.path.join(app, "Contents", "Info.plist")
    try:
        with open(path, "rb") as f:
            info = plistlib.load(f)
    except (OSError, plistlib.InvalidFileException) as e:
        return [f"Info.plist: cannot read ({e})"]
    for key in ("CFBundleIconFile", "CFBundleIconName"):
        if info.get(key) != ICON:
            problems.append(f"Info.plist: {key} is {info.get(key)!r}, expected {ICON!r}")
    return problems


def icns_png_sizes(data):
    """The pixel widths of the PNG images in an icns file; ValueError when it is not one."""
    if len(data) < 8 or data[:4] != b"icns" or struct.unpack(">I", data[4:8])[0] != len(data):
        raise ValueError("not an icns file")
    sizes, i = [], 8
    while i < len(data):
        if i + 8 > len(data):
            raise ValueError("truncated")
        _, length = struct.unpack(">4sI", data[i:i + 8])
        if length < 8 or i + length > len(data):
            raise ValueError("bad entry length")
        body = data[i + 8:i + length]
        if body[:8] == b"\x89PNG\r\n\x1a\n" and len(body) >= 24:
            sizes.append(struct.unpack(">I", body[16:20])[0])
        i += length
    return sizes


def check_icns(app):
    path = os.path.join(app, "Contents", "Resources", ICON + ".icns")
    try:
        with open(path, "rb") as f:
            sizes = icns_png_sizes(f.read())
    except OSError:
        return [f"Resources/{ICON}.icns is missing"]
    except ValueError as e:
        return [f"Resources/{ICON}.icns: {e}"]
    if not sizes:
        return [f"Resources/{ICON}.icns has no PNG images"]
    return []


def check_asset_catalog(entries):
    """Problems with assetutil --info's entries (a JSON list; the first item is the catalog header)."""
    problems = []
    named = [e for e in entries if isinstance(e, dict) and "Name" in e]
    icon_px = [e.get("PixelWidth") or 0 for e in named if e["Name"] == ICON]
    if not icon_px:
        problems.append(f"Assets.car has no {ICON}")
    elif max(icon_px) < APP_ICON_MIN_PX:
        problems.append(f"Assets.car: {ICON} is at most {max(icon_px)} px, expected {APP_ICON_MIN_PX}")
    menu = [e for e in named if e["Name"] == MENU_BAR]
    if not menu:
        problems.append(f"Assets.car has no {MENU_BAR}")
    else:
        missing = MENU_BAR_PX - {e.get("PixelWidth") for e in menu}
        if missing:
            problems.append(f"Assets.car: {MENU_BAR} lacks the {sorted(missing)} px image(s)")
        if not all(str(e.get("Template Mode", "")).lower() == "template" for e in menu):
            problems.append(f"Assets.car: {MENU_BAR} is not a template image")
    return problems


def assetutil_info(car):
    out = subprocess.run(["assetutil", "--info", car], check=True, capture_output=True, text=True).stdout
    return json.loads(out)


def check(app, assetutil_json=None):
    """(problems, notes) for the app bundle at app."""
    problems = check_info_plist(app) + check_icns(app)
    notes = []
    car = os.path.join(app, "Contents", "Resources", "Assets.car")
    if not os.path.isfile(car):
        problems.append("Resources/Assets.car is missing")
    elif assetutil_json is not None:
        problems += check_asset_catalog(assetutil_json)
    elif shutil.which("assetutil"):
        try:
            entries = assetutil_info(car)
        except (subprocess.CalledProcessError, ValueError) as e:
            problems.append(f"Assets.car: assetutil --info failed ({e})")
        else:
            problems += check_asset_catalog(entries)
    else:
        notes.append("assetutil not found: Assets.car contents not checked")
    return problems, notes


def main(argv=None):
    p = argparse.ArgumentParser(description=__doc__.splitlines()[0])
    p.add_argument("app", help="path to ASBApprover.app")
    p.add_argument("--assetutil-json", help="what `assetutil --info Assets.car` printed, instead of running it")
    a = p.parse_args(argv)
    if not os.path.isdir(os.path.join(a.app, "Contents")):
        print(f"{a.app}: not an app bundle", file=sys.stderr)
        return 1
    entries = None
    if a.assetutil_json:
        with open(a.assetutil_json) as f:
            entries = json.load(f)
    problems, notes = check(a.app, entries)
    for n in notes:
        print(f"note: {n}", file=sys.stderr)
    for pr in problems:
        print(f"{a.app}: {pr}", file=sys.stderr)
    if problems:
        return 1
    print(f"{a.app}: icons present (Info.plist, {ICON}.icns, Assets.car)")
    return 0


if __name__ == "__main__":
    sys.exit(main())
