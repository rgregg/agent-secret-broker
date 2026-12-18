#!/bin/bash
# Screenshots of the iPhone app in its Debug demo mode (Sources/App/Demo.swift: fixed requests and history, no
# broker), for checking the layout on a small and a large iPhone, light and dark, at the default text size and a
# large Dynamic Type size. CI runs it on pull requests (macos.yml, job ios-screens) and uploads the PNGs.
#
#   ios/ASBApprover/screenshots.sh path/to/Debug-iphonesimulator/ASBApprover.app OUT_DIR [screen ...]
#
# Screens: list request requestExpanded requestAdvanced requestError history historyDetail (the default: all of them). Files are
# named <device>-<light|dark>-<size>-<screen>.png; size is default, xxxl, or ax5 (the largest accessibility size,
# request screens only, where the decision bar stacks its buttons). The simulators it creates are deleted at the end.
set -euo pipefail
APP="$1"
OUT="$2"
shift 2
SCREENS=("$@")
[ ${#SCREENS[@]} -gt 0 ] || SCREENS=(list request requestExpanded requestAdvanced requestError history historyDetail)
mkdir -p "$OUT"
BUNDLE="$(/usr/libexec/PlistBuddy -c 'Print :CFBundleIdentifier' "$APP/Info.plist")"

# The newest iOS runtime, the iPhone SE (3rd generation) as the small screen and the newest Pro Max as the large one.
read -r RUNTIME SMALL LARGE < <(python3 - <<'PY'
import json, subprocess
j = lambda *a: json.loads(subprocess.check_output(["xcrun", "simctl", "list", *a, "-j"]))
rts = [r for r in j("runtimes")["runtimes"] if r.get("isAvailable") and r["identifier"].split(".")[-1].startswith("iOS")]
rt = max(rts, key=lambda r: [int(x) for x in r["version"].split(".")])
types = [t["identifier"] for t in rt.get("supportedDeviceTypes", [])] or [t["identifier"] for t in j("devicetypes")["devicetypes"]]
small = next((t for t in types if t.endswith("iPhone-SE-3rd-generation")), None) or next(t for t in types if "iPhone-SE" in t)
large = [t for t in types if t.endswith("Pro-Max")][-1]
print(rt["identifier"], small, large)
PY
)
echo "runtime $RUNTIME; small $SMALL; large $LARGE"

CREATED=()
cleanup() {
    for u in "${CREATED[@]}"; do
        xcrun simctl shutdown "$u" >/dev/null 2>&1 || true
        xcrun simctl delete "$u" >/dev/null 2>&1 || true
    done
}
trap cleanup EXIT

for spec in "small:$SMALL" "large:$LARGE"; do
    NAME="${spec%%:*}"
    TYPE="${spec#*:}"
    UDID="$(xcrun simctl create "ASB $NAME" "$TYPE" "$RUNTIME")"
    CREATED+=("$UDID")
    xcrun simctl boot "$UDID"
    xcrun simctl bootstatus "$UDID" -b >/dev/null
    xcrun simctl status_bar "$UDID" override --time 9:41 --batteryState charged --batteryLevel 100 \
        --cellularBars 4 --wifiBars 3 || true
    xcrun simctl install "$UDID" "$APP"
    for appearance in light dark; do
        xcrun simctl ui "$UDID" appearance "$appearance"
        for size in large extra-extra-extra-large accessibility-extra-extra-extra-large; do
            xcrun simctl ui "$UDID" content_size "$size"
            for screen in "${SCREENS[@]}"; do
                case "$size:$screen" in accessibility-*:request*) ;; accessibility-*:*) continue ;; esac
                xcrun simctl terminate "$UDID" "$BUNDLE" >/dev/null 2>&1 || true
                xcrun simctl launch "$UDID" "$BUNDLE" -ASBDemo "$screen" >/dev/null
                sleep 4
                label="$size"
                [ "$size" = large ] && label=default
                [ "$size" = extra-extra-extra-large ] && label=xxxl
                [ "$size" = accessibility-extra-extra-extra-large ] && label=ax5
                xcrun simctl io "$UDID" screenshot "$OUT/$NAME-$appearance-$label-$screen.png" >/dev/null
            done
        done
    done
done
ls -1 "$OUT"
