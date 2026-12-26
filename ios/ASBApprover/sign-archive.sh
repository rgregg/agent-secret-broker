#!/bin/bash
# Ad hoc sign an unsigned ASBApprover.xcarchive with the app's and its two extensions' entitlements, so that
# `xcodebuild -exportArchive` (cloud-managed App Store signing) can re-sign it.
#
# Why: CI archives with CODE_SIGNING_ALLOWED=NO, so it needs no Apple Development certificate on the runner (the
# shared runner VM has one in the account whose private key it does not hold, and Xcode would only offer to
# revoke it). An unsigned binary carries no entitlements, and the export takes the entitlements from the archived
# signature, so without this step the build would lose push (aps-environment) and the app group. The export turns
# aps-environment into production and adds what the distribution profile grants.
#
# usage: sign-archive.sh ARCHIVE PROJECT
#   The ids come from the project's build settings (macos/Signing.xcconfig); the entitlements from the files
#   XcodeGen writes (ios/ASBApprover/Generated/*.entitlements), with $(ASB_APP_GROUP) filled in.
set -euo pipefail
ARCHIVE="$1"
PROJECT="$2"
DIR="$(cd "$(dirname "$0")" && pwd)"
APP="$ARCHIVE/Products/Applications/ASBApprover.app"
APPEX="$APP/PlugIns/ASBApproverReceipt.appex"
CONTENT="$APP/PlugIns/ASBApproverContent.appex"
test -d "$APP" || { echo "no app in $ARCHIVE"; exit 1; }
test -d "$APPEX" || { echo "no extension in $APP"; exit 1; }
test -d "$CONTENT" || { echo "no content extension in $APP"; exit 1; }

setting() {
  xcodebuild -project "$PROJECT" -target ASBApprover -configuration Release -showBuildSettings 2>/dev/null \
    | awk -v k="$1" '$1 == k && $2 == "=" {print $3; exit}'
}
TEAM="$(setting ASB_TEAM_ID)"
APP_ID="$(setting ASB_IOS_BUNDLE_ID)"
APPEX_ID="$(setting ASB_IOS_RECEIPT_BUNDLE_ID)"
CONTENT_ID="$(setting ASB_IOS_CONTENT_BUNDLE_ID)"
GROUP="$(setting ASB_APP_GROUP)"
for v in TEAM APP_ID APPEX_ID CONTENT_ID GROUP; do
  test -n "${!v}" || { echo "build setting for $v is empty"; exit 1; }
done
test "$(/usr/libexec/PlistBuddy -c 'Print :CFBundleIdentifier' "$APP/Info.plist")" = "$APP_ID"
test "$(/usr/libexec/PlistBuddy -c 'Print :CFBundleIdentifier' "$APPEX/Info.plist")" = "$APPEX_ID"
test "$(/usr/libexec/PlistBuddy -c 'Print :CFBundleIdentifier' "$CONTENT/Info.plist")" = "$CONTENT_ID"

WORK="$(mktemp -d)"
trap 'rm -rf "$WORK"' EXIT

# entitlements SOURCE BUNDLE_ID OUT: the generated file with the variables filled in, plus the application and
# team identifiers a signed build carries.
entitlements() {
  sed -e "s/\$(ASB_APP_GROUP)/$GROUP/g" "$1" > "$3"
  if grep -q '\$(' "$3"; then echo "unresolved variable in $1"; exit 1; fi
  /usr/libexec/PlistBuddy -c "Add :application-identifier string $TEAM.$2" \
    -c "Add :com.apple.developer.team-identifier string $TEAM" "$3" > /dev/null
  plutil -lint "$3" > /dev/null
}
entitlements "$DIR/Generated/ASBApproverReceipt.entitlements" "$APPEX_ID" "$WORK/appex.entitlements"
entitlements "$DIR/Generated/ASBApproverContent.entitlements" "$CONTENT_ID" "$WORK/content.entitlements"
entitlements "$DIR/Generated/ASBApprover.entitlements" "$APP_ID" "$WORK/app.entitlements"

# Inside out: anything nested first (none today: ASBApproverKit links statically), then the extensions, the app.
sign() { codesign --force --sign - --timestamp=none --generate-entitlement-der "$@"; }
while IFS= read -r -d '' nested; do
  sign "$nested"
done < <(find "$APP/Frameworks" "$APPEX/Frameworks" "$CONTENT/Frameworks" -maxdepth 1 \( -name '*.framework' -o -name '*.dylib' \) \
  -print0 2>/dev/null)
sign --entitlements "$WORK/appex.entitlements" "$APPEX"
sign --entitlements "$WORK/content.entitlements" "$CONTENT"
sign --entitlements "$WORK/app.entitlements" "$APP"

# The archive's summary names the team, as a signed archive's does.
PLIST="$ARCHIVE/Info.plist"
/usr/libexec/PlistBuddy -c 'Delete :ApplicationProperties:Team' "$PLIST" > /dev/null 2>&1 || true
/usr/libexec/PlistBuddy -c "Add :ApplicationProperties:Team string $TEAM" "$PLIST"

# Check what the export will read.
get() { /usr/libexec/PlistBuddy -c "Print :$1" "$2"; }
codesign -d --entitlements "$WORK/app.check" --xml "$APP" 2>/dev/null
codesign -d --entitlements "$WORK/appex.check" --xml "$APPEX" 2>/dev/null
codesign -d --entitlements "$WORK/content.check" --xml "$CONTENT" 2>/dev/null
test "$(get aps-environment "$WORK/app.check")" = development
test "$(get com.apple.security.application-groups:0 "$WORK/app.check")" = "$GROUP"
test "$(get com.apple.developer.usernotifications.time-sensitive "$WORK/app.check")" = true
test "$(get application-identifier "$WORK/app.check")" = "$TEAM.$APP_ID"
test "$(get com.apple.security.application-groups:0 "$WORK/appex.check")" = "$GROUP"
test "$(get application-identifier "$WORK/appex.check")" = "$TEAM.$APPEX_ID"
test "$(get com.apple.security.application-groups:0 "$WORK/content.check")" = "$GROUP"
test "$(get application-identifier "$WORK/content.check")" = "$TEAM.$CONTENT_ID"
codesign --verify --strict "$APPEX"
codesign --verify --strict "$CONTENT"
codesign --verify --strict "$APP"
echo "ad hoc signed $APP_ID, $APPEX_ID and $CONTENT_ID for team $TEAM (group $GROUP)"
