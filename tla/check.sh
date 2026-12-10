#!/usr/bin/env bash
# Run TLC against all fixed-design and liveness TLA+ configurations.
# Exits 0 only if every model passes with 0 invariant/property violations and 0 deadlocks.
set -euo pipefail

SCRIPT_DIR="$(cd "$(dirname "$0")" && pwd)"

find_jar() {
    if [ -n "${TLA2TOOLS_JAR:-}" ]; then
        printf '%s\n' "$TLA2TOOLS_JAR"
        return 0
    fi
    for candidate in /tmp/tla2tools.jar "$SCRIPT_DIR/tla2tools.jar"; do
        if [ -f "$candidate" ]; then
            printf '%s\n' "$candidate"
            return 0
        fi
    done
    return 1
}

if ! JAR_PATH="$(find_jar)" || [ ! -f "$JAR_PATH" ]; then
    echo "error: tla2tools.jar not found." >&2
    echo "Download it and set TLA2TOOLS_JAR (or place it at /tmp/tla2tools.jar):" >&2
    echo "  curl -fsSL -o /tmp/tla2tools.jar https://github.com/tlaplus/tlaplus/releases/latest/download/tla2tools.jar" >&2
    exit 1
fi
JAR_PATH="$(cd "$(dirname "$JAR_PATH")" && pwd)/$(basename "$JAR_PATH")"

WORKERS="${TLC_WORKERS:-auto}"
DOCKER_IMAGE="${TLC_DOCKER_IMAGE:-eclipse-temurin:21-jre}"

if command -v java >/dev/null 2>&1; then
    RUNNER="java"
elif command -v docker >/dev/null 2>&1; then
    RUNNER="docker"
else
    echo "error: neither 'java' nor 'docker' is available on PATH." >&2
    exit 1
fi

METADIR=""
if [ "$RUNNER" = "java" ]; then
    METADIR="$(mktemp -d "${TMPDIR:-/tmp}/asb-tlc-XXXXXX")"
    trap 'rm -rf "$METADIR"' EXIT
fi

run_tlc() {
    local spec="$1"
    local cfg="$2"
    if [ "$RUNNER" = "java" ]; then
        local run_meta="$METADIR/${cfg%.cfg}"
        mkdir -p "$run_meta"
        (cd "$SCRIPT_DIR" && java -XX:+UseParallelGC -cp "$JAR_PATH" tlc2.TLC \
            -workers "$WORKERS" \
            -cleanup \
            -metadir "$run_meta" \
            -config "$cfg" \
            "$spec")
    else
        docker run --rm \
            -v "$SCRIPT_DIR:/work:ro" \
            -v "$JAR_PATH:/tla2tools.jar:ro" \
            -w /work \
            "$DOCKER_IMAGE" \
            java -XX:+UseParallelGC -cp /tla2tools.jar tlc2.TLC \
            -workers "$WORKERS" \
            -cleanup \
            -metadir /tmp/tlc-states \
            -config "$cfg" \
            "$spec"
    fi
}

CHECKS=(
    "BrokerLockOrder.tla:BrokerLockOrder_Fixed.cfg"
    "ApprovalLifecycle.tla:ApprovalLifecycle_Fixed.cfg"
    "ApprovalLifecycle.tla:ApprovalLifecycle_Liveness.cfg"
    "CatalogAndCredLifecycle.tla:CatalogAndCredLifecycle_Fixed.cfg"
    "SessionsAndWsHeld.tla:SessionsAndWsHeld_Fixed.cfg"
    "PlanStateMachine.tla:PlanStateMachine_Fixed.cfg"
    "PlanStateMachine.tla:PlanStateMachine_Inflight2_Fixed.cfg"
    "ApproverClientSync.tla:ApproverClientSync_Fixed.cfg"
)

passed=0
failed=0

echo "Running ${#CHECKS[@]} TLC model checks via $RUNNER ($JAR_PATH)..."
for entry in "${CHECKS[@]}"; do
    spec="${entry%%:*}"
    cfg="${entry##*:}"
    if output="$(run_tlc "$spec" "$cfg" 2>&1)"; then
        summary="$(printf '%s\n' "$output" | grep -E 'states generated' | tail -n 1 || true)"
        printf '  PASS  %-40s %s\n' "$cfg" "$summary"
        passed=$((passed + 1))
    else
        printf '  FAIL  %-40s\n' "$cfg" >&2
        printf '%s\n' "$output" >&2
        failed=$((failed + 1))
    fi
done

echo ""
echo "Summary: $passed passed, $failed failed."
[ "$failed" -eq 0 ]
