#!/usr/bin/env bash
# Turns a directory of asb-approver .debs into a signed flat apt repository, in place: Packages(.gz), Release,
# InRelease, Release.gpg, and the public key (asb-approver-archive-keyring.asc/.gpg). The release job attaches all
# of it to the GitHub release, so
#
#     https://github.com/<repo>/releases/latest/download/
#
# is an apt repository that always holds the newest release (docs/install.md has the one-time setup).
#
# usage: APT_SIGNING_KEY="$(cat private.asc)" APT_KEY_FINGERPRINT=<40 hex> tools/make_apt_repo.sh DIR
#   APT_SIGNING_KEY      the ASCII-armored private key, without a passphrase. It never touches the disk outside a
#                        temporary GNUPGHOME that is removed on exit.
#   APT_KEY_FINGERPRINT  the fingerprint users were told to trust (docs/install.md). The signing key and the public
#                        key that is published must both have it, so a replaced secret cannot quietly become a new
#                        published key.
#   APT_PUBLIC_KEY       the public key to publish (default: the one in the repository,
#                        crates/asb-approver/packaging/asb-approver-archive-keyring.asc).
# Needs dpkg-scanpackages (dpkg-dev), apt-ftparchive (apt-utils), gpg and gpgv. Ends by running check_apt_repo.sh.
set -euo pipefail

here="$(cd "$(dirname "$0")" && pwd)"
dir="${1:?usage: make_apt_repo.sh DIR}"
test -n "${APT_SIGNING_KEY:-}" || { echo "APT_SIGNING_KEY is not set" >&2; exit 1; }
want="$(printf '%s' "${APT_KEY_FINGERPRINT:-}" | tr -d ' ' | tr '[:lower:]' '[:upper:]')"
[[ "$want" =~ ^[0-9A-F]{40}$ ]] || { echo "APT_KEY_FINGERPRINT must be the key's 40-hex-digit fingerprint" >&2; exit 1; }
public="${APT_PUBLIC_KEY:-$here/../crates/asb-approver/packaging/asb-approver-archive-keyring.asc}"
test -f "$public" || { echo "no public key at $public" >&2; exit 1; }
public="$(realpath "$public")"
ls "$dir"/*.deb >/dev/null 2>&1 || { echo "no .deb in $dir" >&2; exit 1; }
cd "$dir"

GNUPGHOME="$(mktemp -d)"
export GNUPGHOME
trap 'rm -rf "$GNUPGHOME"' EXIT

pub_fprs="$(gpg --batch --show-keys --with-colons "$public" | awk -F: '/^fpr:/ {print $10}')"
test "$pub_fprs" = "$want" \
  || { echo "the public key to publish is not exactly the pinned key $want (has: ${pub_fprs:-none})" >&2; exit 1; }

printf '%s\n' "$APT_SIGNING_KEY" | gpg --batch --quiet --import
fpr="$(gpg --batch --with-colons --list-secret-keys | awk -F: '/^fpr:/ {print $10; exit}')"
test -n "$fpr" || { echo "APT_SIGNING_KEY holds no secret key" >&2; exit 1; }
test "$fpr" = "$want" \
  || { echo "APT_SIGNING_KEY is key $fpr, not the pinned key $want: refusing to sign with it" >&2; exit 1; }

# Filename is relative to the repository URL, which is also where the .debs are (no ./ prefix).
dpkg-scanpackages --multiversion . /dev/null 2>/dev/null | sed 's|^Filename: \./|Filename: |' > Packages
gzip -9nkf Packages
archs="$(sed -n 's/^Architecture: //p' Packages | sort -u | tr '\n' ' ' | sed 's/ $//')"
apt-ftparchive \
  -o APT::FTPArchive::Release::Origin="asb-approver" \
  -o APT::FTPArchive::Release::Label="asb-approver" \
  -o APT::FTPArchive::Release::Architectures="$archs" \
  -o APT::FTPArchive::Release::Description="ASB Approver for Linux" \
  release . > Release.new
mv Release.new Release
gpg --batch --yes --local-user "$fpr!" --digest-algo SHA512 --clearsign -o InRelease Release
gpg --batch --yes --local-user "$fpr!" --digest-algo SHA512 -abs -o Release.gpg Release
# Publish the pinned public key, not one exported from the secret.
cp "$public" asb-approver-archive-keyring.asc
gpg --batch --yes --dearmor -o asb-approver-archive-keyring.gpg asb-approver-archive-keyring.asc

echo "signed with $fpr; architectures: $archs"
grep -E '^(Package|Version|Architecture|Filename):' Packages
APT_KEY_FINGERPRINT="$want" "$here/check_apt_repo.sh" .
