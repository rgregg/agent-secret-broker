#!/usr/bin/env bash
# Smoke test of the self-hosted quick start (deploy/quickstart/compose.yaml) against a local image:
# setup, start, the proxy's sign-in, the approval site behind it and the client API.
#
#   docker build -t asb-local:smoke . && tools/quickstart_smoke.sh asb-local:smoke
#
# Uses its own compose project and high ports, and removes the containers and volumes afterwards.
set -euo pipefail
image=${1:?usage: quickstart_smoke.sh IMAGE}
here=$(cd "$(dirname "$0")/.." && pwd)
export ASB_IMAGE=$image ASB_HTTP_PORT=${ASB_HTTP_PORT:-28080} ASB_HTTPS_PORT=${ASB_HTTPS_PORT:-28443} ASB_API_PORT=${ASB_API_PORT:-28444}
dc() { docker compose -p asb-smoke -f "$here/deploy/quickstart/compose.yaml" "$@"; }
cleanup() { dc down -v --remove-orphans >/dev/null 2>&1 || true; }
trap cleanup EXIT
fail() { echo "FAIL: $*" >&2; dc logs --tail 50 >&2 || true; exit 1; }
cleanup

# start before setup: the broker refuses, and says how to set up
dc up -d broker >/dev/null 2>&1 || true
sleep 3
grep -q "docker compose run --rm broker setup" <<<"$(dc logs broker 2>&1)" || fail "no setup hint before setup"
dc down >/dev/null 2>&1

out=$(dc run --rm -T broker setup 2>/dev/null)
pw=$(printf '%s\n' "$out" | sed -n 's/^  Password  *//p')
[ -n "$pw" ] || fail "setup printed no password"
grep -q "Already set up" <<<"$(dc run --rm -T broker setup 2>/dev/null)" || fail "second setup is not a no-op"

dc up -d --wait --wait-timeout 120 >/dev/null || fail "stack did not become healthy"
grep -qF "$pw" <<<"$(dc logs broker 2>&1)" && fail "the password reached the broker's log"

# trust Caddy's own CA the way a user would (docs/quickstart.md, "HTTPS"), instead of turning the check off
ca=$(mktemp); trap 'rm -f "$ca"; cleanup' EXIT
for _ in $(seq 1 30); do dc exec -T proxy cat /proxy/caddy/pki/authorities/local/root.crt > "$ca" 2>/dev/null && [ -s "$ca" ] && break; sleep 1; done
[ -s "$ca" ] || fail "no Caddy root certificate"
code() { curl -s --cacert "$ca" -o /dev/null -w '%{http_code}' "$@"; }
for _ in $(seq 1 30); do [ "$(code "https://localhost:$ASB_HTTPS_PORT/")" = 401 ] && break; sleep 1; done
[ "$(code "https://localhost:$ASB_HTTPS_PORT/")" = 401 ] || fail "approval site is not behind the sign-in"
[ "$(code -u "admin:wrong" "https://localhost:$ASB_HTTPS_PORT/")" = 401 ] || fail "a wrong password got in"
[ "$(code -H 'X-ASB-User: admin' "https://localhost:$ASB_HTTPS_PORT/")" = 401 ] || fail "the identity header alone got in"
page=$(curl -s --cacert "$ca" -u "admin:$pw" "https://localhost:$ASB_HTTPS_PORT/")
grep -q "class=who>admin<" <<<"$page" || fail "signed-in page does not show the approver"
[ "$(code "https://localhost:$ASB_API_PORT/v1/status")" = 401 ] || fail "client API through the proxy"
[ "$(code "http://127.0.0.1:8800/v1/status")" = 401 ] || fail "client API on loopback"
# through the proxy the broker sees the real client (X-Forwarded-For from the proxy's fixed address), not the proxy
audit=$(dc exec -T broker cat /data/audit.jsonl)
grep -q '"effective": "[0-9.]*", "event": "client_peer_observed", "gated": false, "in_trusted_proxies": true' <<<"$audit" \
  || fail "no request through the proxy was attributed to its real client"
grep -q '"effective": "172.31.240.10"' <<<"$audit" && fail "a request was attributed to the proxy itself"
[ "$(code "http://localhost:$ASB_HTTP_PORT/")" = 301 ] || fail "no http -> https redirect"

dc restart broker >/dev/null && dc up -d --wait --wait-timeout 120 >/dev/null || fail "restart"
[ "$(code -u "admin:$pw" "https://localhost:$ASB_HTTPS_PORT/")" = 200 ] || fail "login lost across a restart"
echo "quick start smoke test passed"
