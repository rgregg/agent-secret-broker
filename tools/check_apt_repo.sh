#!/usr/bin/env bash
# Checks that DIR holds a complete, consistent asb-approver apt repository, as apt will see it:
#   - asb-approver-archive-keyring.asc is exactly the pinned key (APT_KEY_FINGERPRINT);
#   - InRelease and Release.gpg verify with that key alone, and InRelease signs the same text as Release;
#   - Release lists Packages and Packages.gz with the right sizes and SHA256;
#   - every Packages entry's file is there with its size and SHA256, and every .deb has an entry.
# make_apt_repo.sh runs it after signing; the release job runs it again on the files downloaded from the draft
# release, before publishing it.
#
# usage: APT_KEY_FINGERPRINT=<40 hex> tools/check_apt_repo.sh DIR
# Needs gpg, gpgv, sha256sum.
set -euo pipefail

dir="${1:?usage: check_apt_repo.sh DIR}"
want="$(printf '%s' "${APT_KEY_FINGERPRINT:-}" | tr -d ' ' | tr '[:lower:]' '[:upper:]')"
[[ "$want" =~ ^[0-9A-F]{40}$ ]] || { echo "APT_KEY_FINGERPRINT must be the key's 40-hex-digit fingerprint" >&2; exit 1; }
cd "$dir"
fail() { echo "apt repository check: $*" >&2; exit 1; }
for f in InRelease Release Release.gpg Packages Packages.gz asb-approver-archive-keyring.asc; do
  test -s "$f" || fail "$f is missing"
done
ls ./*.deb >/dev/null 2>&1 || fail "no .deb"

tmp="$(mktemp -d)"
trap 'rm -rf "$tmp"' EXIT
fprs="$(GNUPGHOME="$tmp" gpg --batch --show-keys --with-colons asb-approver-archive-keyring.asc 2>/dev/null \
  | awk -F: '/^fpr:/ {print $10}')"
test "$fprs" = "$want" || fail "the published key is not exactly the pinned key $want (has: ${fprs:-none})"
GNUPGHOME="$tmp" gpg --batch --quiet --dearmor -o "$tmp/key.gpg" asb-approver-archive-keyring.asc

gpgv --keyring "$tmp/key.gpg" --output "$tmp/signed" InRelease 2>/dev/null || fail "InRelease does not verify"
gpgv --keyring "$tmp/key.gpg" Release.gpg Release 2>/dev/null || fail "Release.gpg does not verify"
cmp -s "$tmp/signed" Release || fail "InRelease does not sign the same text as Release"

# Release's SHA256 section: " <sha256> <size> <name>"
for f in Packages Packages.gz; do
  line="$(awk -v f="$f" '/^SHA256:/ {s=1; next} /^[^ ]/ {s=0} s && $3 == f {print $1, $2}' Release)"
  test -n "$line" || fail "Release does not list $f"
  test "$line" = "$(sha256sum "$f" | cut -d' ' -f1) $(stat -c %s "$f")" || fail "$f does not match Release"
done
gzip -dc Packages.gz | cmp -s - Packages || fail "Packages.gz is not Packages"

listed=0
while read -r name size sha; do
  [[ "$name" != */* && "$name" == *.deb ]] || fail "unexpected Filename $name"
  test -f "$name" || fail "$name is in Packages but missing"
  test "$size" = "$(stat -c %s "$name")" || fail "$name: size differs from Packages"
  test "$sha" = "$(sha256sum "$name" | cut -d' ' -f1)" || fail "$name: SHA256 differs from Packages"
  listed=$((listed + 1))
done < <(awk '/^Filename:/ {f=$2} /^Size:/ {s=$2} /^SHA256:/ {h=$2} /^$/ {if (f) print f, s, h; f=""} END {if (f) print f, s, h}' Packages)
for d in ./*.deb; do
  grep -qx "Filename: ${d#./}" Packages || fail "${d#./} is not in Packages"
done
test "$listed" -eq "$(ls ./*.deb | wc -l)" || fail "Packages and the .debs differ in number"
echo "apt repository OK: $listed packages, signed by $want"
