#!/bin/bash
# Sign ASBApprover.app with hardened runtime, inside out: Sparkle's helpers, Sparkle.framework, then the app.
# (codesign --deep is not used: Apple advises against it, and Downloader.xpc must keep its entitlements.)
#
# usage: sign-app.sh APP IDENTITY [KEYCHAIN] [PROFILE]
#   IDENTITY "-" signs ad hoc (no timestamp); anything else is a Developer ID identity, signed with a
#   secure timestamp, from KEYCHAIN if given (pass "" for none).
#   PROFILE is a Developer ID provisioning profile for the app's bundle id with the Time Sensitive
#   Notifications capability. With it the app is signed with the
#   com.apple.developer.usernotifications.time-sensitive entitlement (plus the application and team
#   identifiers the profile names) and the profile is embedded, so approval prompts can break through Focus.
#   Without it the app carries no entitlements: a restricted entitlement without a matching profile makes
#   macOS refuse to launch the app, so an ad hoc build never gets one.
set -euo pipefail
APP="$1"
IDENTITY="$2"
KEYCHAIN="${3:-}"
PROFILE="${4:-}"

args=(--force --options runtime --sign "$IDENTITY")
if [ "$IDENTITY" != "-" ]; then
  args+=(--timestamp)
fi
if [ -n "$KEYCHAIN" ]; then
  args+=(--keychain "$KEYCHAIN")
fi

FW="$APP/Contents/Frameworks/Sparkle.framework"
if [ -d "$FW" ]; then
  V="$FW/Versions/$(readlink "$FW/Versions/Current")"
  if [ -e "$V/XPCServices/Installer.xpc" ]; then
    codesign "${args[@]}" "$V/XPCServices/Installer.xpc"
  fi
  if [ -e "$V/XPCServices/Downloader.xpc" ]; then
    codesign "${args[@]}" --preserve-metadata=entitlements "$V/XPCServices/Downloader.xpc"
  fi
  codesign "${args[@]}" "$V/Autoupdate"
  codesign "${args[@]}" "$V/Updater.app"
  codesign "${args[@]}" "$FW"
fi

app_args=("${args[@]}")
if [ -n "$PROFILE" ]; then
  if [ "$IDENTITY" = "-" ]; then
    echo "a provisioning profile needs a Developer ID identity, not ad hoc signing" >&2
    exit 1
  fi
  WORK="$(mktemp -d)"
  trap 'rm -rf "$WORK"' EXIT
  security cms -D -i "$PROFILE" > "$WORK/profile.plist"
  PB=/usr/libexec/PlistBuddy
  get() { "$PB" -c "Print :Entitlements:$1" "$WORK/profile.plist" 2>/dev/null || true; }
  APPID="$(get com.apple.application-identifier)"
  TEAM="$(get com.apple.developer.team-identifier)"
  TS="$(get com.apple.developer.usernotifications.time-sensitive)"
  BUNDLE="$("$PB" -c 'Print :CFBundleIdentifier' "$APP/Contents/Info.plist")"
  if [ "$TS" != "true" ]; then
    echo "the provisioning profile does not grant Time Sensitive Notifications (enable it on the App ID," \
         "then download the profile again)" >&2
    exit 1
  fi
  if [ -z "$TEAM" ] || [ "$APPID" != "$TEAM.$BUNDLE" ]; then
    echo "the provisioning profile is for '$APPID', but the app is '$TEAM.$BUNDLE'" >&2
    exit 1
  fi
  ENT="$WORK/app.entitlements"
  "$PB" -c "Add :com.apple.application-identifier string $APPID" \
        -c "Add :com.apple.developer.team-identifier string $TEAM" \
        -c "Add :com.apple.developer.usernotifications.time-sensitive bool true" "$ENT" > /dev/null
  cp "$PROFILE" "$APP/Contents/embedded.provisionprofile"
  app_args+=(--entitlements "$ENT")
fi
codesign "${app_args[@]}" "$APP"
codesign --verify --deep --strict --verbose=2 "$APP"
if [ -n "$PROFILE" ]; then
  codesign -d --entitlements - "$APP" 2>/dev/null | grep -q usernotifications.time-sensitive \
    || { echo "the signed app lacks the time-sensitive entitlement" >&2; exit 1; }
fi
