#!/bin/bash
# Sign ASBApprover.app with hardened runtime, inside out: Sparkle's helpers, Sparkle.framework, then the app.
# (codesign --deep is not used: Apple advises against it, and Downloader.xpc must keep its entitlements.)
#
# usage: sign-app.sh APP IDENTITY [KEYCHAIN]
#   IDENTITY "-" signs ad hoc (no timestamp); anything else is a Developer ID identity, signed with a
#   secure timestamp, from KEYCHAIN if given.
set -euo pipefail
APP="$1"
IDENTITY="$2"
KEYCHAIN="${3:-}"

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
codesign "${args[@]}" "$APP"
codesign --verify --deep --strict --verbose=2 "$APP"
