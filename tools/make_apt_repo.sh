#!/usr/bin/env bash
# Turns a directory of asb-approver .debs into a signed flat apt repository, in place: Packages(.gz), Release,
# InRelease, Release.gpg, and the public key (asb-approver-archive-keyring.asc/.gpg). The release workflow
# uploads all of it to the GitHub release, so
#
#     https://github.com/<repo>/releases/latest/download/
#
# is an apt repository that always holds the newest release (docs/install.md has the one-time setup).
#
# usage: APT_SIGNING_KEY="$(cat private.asc)" tools/make_apt_repo.sh DIR
#   APT_SIGNING_KEY  the ASCII-armored private key, without a passphrase. It never touches the disk outside a
#                    temporary GNUPGHOME that is removed on exit.
# Needs dpkg-scanpackages (dpkg-dev), apt-ftparchive (apt-utils), gpg and gpgv.
set -euo pipefail

dir="${1:?usage: make_apt_repo.sh DIR}"
test -n "${APT_SIGNING_KEY:-}" || { echo "APT_SIGNING_KEY is not set" >&2; exit 1; }
ls "$dir"/*.deb >/dev/null 2>&1 || { echo "no .deb in $dir" >&2; exit 1; }
cd "$dir"

GNUPGHOME="$(mktemp -d)"
export GNUPGHOME
trap 'rm -rf "$GNUPGHOME"' EXIT
printf '%s\n' "$APT_SIGNING_KEY" | gpg --batch --quiet --import
fpr="$(gpg --batch --with-colons --list-secret-keys | awk -F: '/^fpr:/ {print $10; exit}')"
test -n "$fpr" || { echo "APT_SIGNING_KEY holds no secret key" >&2; exit 1; }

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
gpg --batch --yes --local-user "$fpr" --digest-algo SHA512 --clearsign -o InRelease Release
gpg --batch --yes --local-user "$fpr" --digest-algo SHA512 -abs -o Release.gpg Release
gpg --batch --armor --export "$fpr" > asb-approver-archive-keyring.asc
gpg --batch --export "$fpr" > asb-approver-archive-keyring.gpg

# What apt will check.
gpgv --keyring "$PWD/asb-approver-archive-keyring.gpg" InRelease >/dev/null 2>&1 \
  || { echo "InRelease does not verify with the exported key" >&2; exit 1; }
echo "signed with $fpr; architectures: $archs"
grep -E '^(Package|Version|Architecture|Filename):' Packages
