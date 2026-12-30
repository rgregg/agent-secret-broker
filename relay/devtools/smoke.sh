#!/bin/sh
# End to end on the local stack: build, start, attest and register a fake device, push both kinds through the relay
# to the fake APNs over HTTP/2, check what the fake APNs got, stop. Exit 0 only if all of it worked.
set -eu
cd "$(dirname "$0")/.."
dc() { docker compose -f compose.yaml "$@"; }
trap 'dc down -v >/dev/null 2>&1 || true' EXIT
dc --profile tools build    # up --build skips the tools service (it has a profile), so build it too
dc up -d --wait
dc run --rm tools python devtools/fake_device.py register --relay http://relay:8080 --state /devstate
dc run --rm tools python devtools/fake_device.py push --relay http://relay:8080 --state /devstate
dc run --rm tools python devtools/fake_device.py push --relay http://relay:8080 --state /devstate --kind clean
got=$(dc exec -T fake-apns python -c "import urllib.request,ssl;print(urllib.request.urlopen('https://localhost:8443/pushes',context=ssl._create_unverified_context()).read().decode())")
echo "$got" | python3 -c '
import json, sys
p = json.load(sys.stdin)["pushes"]
assert [x["push_type"] for x in p] == ["alert", "background"], p
assert p[0]["payload"]["aps"]["alert"]["title"] == "Approval request", p[0]
assert p[0]["topic"] == "com.example.asb-approver", p[0]
assert p[1]["payload"]["aps"] == {"content-available": 1}, p[1]
print("smoke: ok,", len(p), "pushes reached the fake APNs over HTTP/2")
'
dc logs relay | grep -q '"route":"/v1/push","status":200'
