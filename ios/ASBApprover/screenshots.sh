#!/bin/bash
# Screenshots of the iOS app in its Debug demo mode (Sources/App/Demo.swift: fixed requests and history, no
# broker), for checking the layout on a small and a large iPhone, light and dark, at the default text size and a
# large Dynamic Type size, and on the largest iPad in portrait and landscape (light and dark, default text size). CI runs it on pull requests (macos.yml, job ios-screens) and uploads the PNGs.
#
#   ios/ASBApprover/screenshots.sh path/to/Debug-iphonesimulator/ASBApprover.app OUT_DIR [screen ...]
#
# Screens: list request requestExpanded requestAdvanced requestError history historyDetail settings (the default: all
# of them). Files are named <device>-<light|dark>-<size>-<screen>.png; device is small, large, ipad (portrait) or
# ipad-landscape; size is default, xxxl, or ax5 (the largest accessibility size, request screens only, where the
# decision bar stacks its buttons). The simulators it creates are deleted at the end. ASB_SCREEN_DEVICES picks the
# devices (default "small large ipad"; CI runs the iPhones and the iPad as two jobs).
set -euo pipefail
APP="$1"
OUT="$2"
shift 2
SCREENS=("$@")
[ ${#SCREENS[@]} -gt 0 ] || SCREENS=(list request requestExpanded requestAdvanced requestError history historyDetail settings)
mkdir -p "$OUT"
BUNDLE="$(/usr/libexec/PlistBuddy -c 'Print :CFBundleIdentifier' "$APP/Info.plist")"

# The newest iOS runtime, the iPhone SE (3rd generation) as the small screen, the newest Pro Max as the large one,
# and the newest 13-inch (else 12.9-inch, else any) iPad Pro.
read -r RUNTIME SMALL LARGE IPAD < <(python3 - <<'PY'
import json, subprocess
j = lambda *a: json.loads(subprocess.check_output(["xcrun", "simctl", "list", *a, "-j"]))
rts = [r for r in j("runtimes")["runtimes"] if r.get("isAvailable") and r["identifier"].split(".")[-1].startswith("iOS")]
rt = max(rts, key=lambda r: [int(x) for x in r["version"].split(".")])
types = [t["identifier"] for t in rt.get("supportedDeviceTypes", [])] or [t["identifier"] for t in j("devicetypes")["devicetypes"]]
small = next((t for t in types if t.endswith("iPhone-SE-3rd-generation")), None) or next(t for t in types if "iPhone-SE" in t)
large = [t for t in types if t.endswith("Pro-Max")][-1]
pads = [t for t in types if "iPad-Pro" in t]
ipad = ([t for t in pads if "13-inch" in t] or [t for t in pads if "12-9-inch" in t] or pads
        or [t for t in types if "iPad" in t])[-1]
print(rt["identifier"], small, large, ipad)
PY
)
echo "runtime $RUNTIME; small $SMALL; large $LARGE; iPad $IPAD"

CREATED=()
cleanup() {
    for u in "${CREATED[@]}"; do
        xcrun simctl shutdown "$u" >/dev/null 2>&1 || true
        xcrun simctl delete "$u" >/dev/null 2>&1 || true
    done
}
trap cleanup EXIT

for spec in "small:$SMALL" "large:$LARGE" "ipad:$IPAD"; do
    NAME="${spec%%:*}"
    TYPE="${spec#*:}"
    case " ${ASB_SCREEN_DEVICES:-small large ipad} " in *" $NAME "*) ;; *) continue ;; esac
    UDID="$(xcrun simctl create "ASB $NAME" "$TYPE" "$RUNTIME")"
    CREATED+=("$UDID")
    xcrun simctl boot "$UDID"
    xcrun simctl bootstatus "$UDID" -b >/dev/null
    xcrun simctl status_bar "$UDID" override --time 9:41 --batteryState charged --batteryLevel 100 \
        --cellularBars 4 --wifiBars 3 || true
    xcrun simctl install "$UDID" "$APP"
    # The iPad at the default text size only, in portrait and (-ASBLandscape: the app turns its window) landscape.
    SIZES=(large extra-extra-extra-large accessibility-extra-extra-extra-large)
    ORIENTATIONS=(portrait)
    if [ "$NAME" = ipad ]; then
        SIZES=(large)
        ORIENTATIONS=(portrait landscape)
    fi
    for appearance in light dark; do
        xcrun simctl ui "$UDID" appearance "$appearance"
        for size in "${SIZES[@]}"; do
            xcrun simctl ui "$UDID" content_size "$size"
            for orientation in "${ORIENTATIONS[@]}"; do
                device="$NAME"
                extra=()
                if [ "$orientation" = landscape ]; then
                    device="$NAME-landscape"
                    extra=(-ASBLandscape)
                fi
                for screen in "${SCREENS[@]}"; do
                    case "$size:$screen" in accessibility-*:request*) ;; accessibility-*:*) continue ;; esac
                    xcrun simctl terminate "$UDID" "$BUNDLE" >/dev/null 2>&1 || true
                    xcrun simctl launch "$UDID" "$BUNDLE" -ASBDemo "$screen" ${extra[@]+"${extra[@]}"} >/dev/null
                    sleep 4
                    label="$size"
                    [ "$size" = large ] && label=default
                    [ "$size" = extra-extra-extra-large ] && label=xxxl
                    [ "$size" = accessibility-extra-extra-extra-large ] && label=ax5
                    xcrun simctl io "$UDID" screenshot "$OUT/$device-$appearance-$label-$screen.png" >/dev/null
                done
            done
        done
    done
done
ls -1 "$OUT"
