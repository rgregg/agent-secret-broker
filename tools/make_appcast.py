#!/usr/bin/env python3
"""Write the Sparkle appcast for one tagged release of the ASB Approver app.

usage: sign_update --ed-key-file - ASBApprover-macos.zip | make_appcast.py --tag v0.6.0 --build 42 \\
           --repo rgregg/agent-secret-broker > appcast.xml

stdin is what Sparkle's `sign_update` prints for the zip: `sparkle:edSignature="..." length="..."`.
`--build` is the app's CFBundleVersion (the macos workflow's run number), which Sparkle compares to decide
whether an update is newer. The feed has one item, the release itself; the app reads it from
releases/latest/download/appcast.xml. Bad input exits nonzero and writes nothing.
"""
import argparse
import base64
import binascii
import email.utils
import re
import sys
from xml.sax.saxutils import escape, quoteattr

ZIP = "ASBApprover-macos.zip"
MIN_MACOS = "14.0"
_TAG = re.compile(r"^v([0-9]+\.[0-9]+\.[0-9]+(?:-[0-9A-Za-z.]+)?)$")
_BUILD = re.compile(r"^[1-9][0-9]{0,9}$")
_REPO = re.compile(r"^[A-Za-z0-9_.-]+/[A-Za-z0-9_.-]+$")
_SIGNED = re.compile(r'^\s*sparkle:edSignature="([A-Za-z0-9+/=]+)"\s+length="([1-9][0-9]{0,11})"\s*$')


def parse_signed(text):
    """(signature, length) from sign_update's output; ValueError when it is not exactly that."""
    m = _SIGNED.match(text or "")
    if not m:
        raise ValueError("expected sign_update output: sparkle:edSignature=\"...\" length=\"...\"")
    sig, length = m.groups()
    try:
        raw = base64.b64decode(sig, validate=True)
    except (binascii.Error, ValueError):
        raise ValueError("the signature is not base64") from None
    if len(raw) != 64:
        raise ValueError("an EdDSA signature is 64 bytes")
    return sig, length


def render(tag, build, repo, signed, pub_date=None):
    """The appcast XML for this release."""
    m = _TAG.match(tag or "")
    if not m:
        raise ValueError(f"not a release tag: {tag!r}")
    if not _BUILD.match(build or ""):
        raise ValueError(f"not a build number: {build!r}")
    if not _REPO.match(repo or "") or ".." in repo:
        raise ValueError(f"not a repository: {repo!r}")
    version = m.group(1)
    sig, length = parse_signed(signed)
    pub_date = pub_date or email.utils.formatdate(usegmt=True)
    base = f"https://github.com/{repo}/releases"
    url = f"{base}/download/{tag}/{ZIP}"
    return f'''<?xml version="1.0" encoding="utf-8"?>
<rss version="2.0" xmlns:sparkle="http://www.andymatuschak.org/xml-namespaces/sparkle">
  <channel>
    <title>ASB Approver</title>
    <link>{escape(base)}</link>
    <item>
      <title>Version {escape(version)}</title>
      <pubDate>{escape(pub_date)}</pubDate>
      <sparkle:version>{escape(build)}</sparkle:version>
      <sparkle:shortVersionString>{escape(version)}</sparkle:shortVersionString>
      <sparkle:minimumSystemVersion>{MIN_MACOS}</sparkle:minimumSystemVersion>
      <sparkle:releaseNotesLink>{escape(f"{base}/tag/{tag}")}</sparkle:releaseNotesLink>
      <enclosure url={quoteattr(url)} length={quoteattr(length)} type="application/octet-stream"
                 sparkle:edSignature={quoteattr(sig)}/>
    </item>
  </channel>
</rss>
'''


def main(argv=None):
    p = argparse.ArgumentParser(description=__doc__.split("\n\n")[0])
    p.add_argument("--tag", required=True)
    p.add_argument("--build", required=True)
    p.add_argument("--repo", required=True)
    a = p.parse_args(argv)
    try:
        out = render(a.tag, a.build, a.repo, sys.stdin.read())
    except ValueError as e:
        print(f"make_appcast: {e}", file=sys.stderr)
        return 1
    sys.stdout.write(out)
    return 0


if __name__ == "__main__":
    sys.exit(main())
