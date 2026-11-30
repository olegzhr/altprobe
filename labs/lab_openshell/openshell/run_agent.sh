#!/usr/bin/env bash
# Build the LangChain/HTTP workload image and run the native OpenShell scenario.
set -euo pipefail

HERE="$(cd "$(dirname "${BASH_SOURCE[0]}")" && pwd)"
LAB_DIR="$(cd "$HERE/.." && pwd)"
IMAGE="${OPENSHELL_AGENT_IMAGE:-openshell-langchain:lab}"
NAME="${OPENSHELL_SANDBOX_NAME:-ai-$(date -u +%s)-$RANDOM}"
GATEWAY="${OPENSHELL_GATEWAY:-altprobe-openshell-lab}"
SPOOL="${OPENSHELL_SPOOL_DIR:-$LAB_DIR/openshell-logs}"
RECEIPT="${OPENSHELL_RUN_RECEIPT:-$LAB_DIR/.local/native-run.json}"

command -v docker >/dev/null || { echo "missing: docker" >&2; exit 1; }
command -v openshell >/dev/null || { echo "missing: openshell CLI" >&2; exit 1; }
command -v python3 >/dev/null || { echo "missing: python3" >&2; exit 1; }

cd "$LAB_DIR"
if [ "${OPENSHELL_AGENT_BUILD:-1}" = 1 ]; then
    docker build -t "$IMAGE" "$HERE"
fi
APISIX_ID=$(docker compose ps -q apisix)
[ -n "$APISIX_ID" ] || { echo "APISIX is not running; start docker compose first" >&2; exit 1; }
ALTPROBE_ID=$(docker compose ps -q altprobe)
[ -n "$ALTPROBE_ID" ] || { echo "Altprobe is not running; start docker compose first" >&2; exit 1; }
binary_sha=$(docker exec "$ALTPROBE_ID" sha256sum /usr/local/bin/altprobe)
binary_sha=${binary_sha%% *}
APISIX_IP=$(docker inspect -f '{{range .NetworkSettings.Networks}}{{.IPAddress}}{{end}}' "$APISIX_ID")
[ -n "$APISIX_IP" ] || { echo "cannot resolve APISIX container IP" >&2; exit 1; }
REQUEST_URI="/test-api/v1/chat/completions?lab_run=${NAME}"
MODEL_URL="http://${APISIX_IP}:9080${REQUEST_URI}"

since=$(date -u +%s)
openshell --gateway "$GATEWAY" sandbox create --name "$NAME" --from "$IMAGE" --detach \
    --env "MODEL_URL=$MODEL_URL" -- \
    python -c 'import time; time.sleep(900)'
sandbox_id=$(openshell --gateway "$GATEWAY" sandbox get "$NAME" --output json |
    python3 -c 'import json, sys; print(json.load(sys.stdin)["id"])')

# Default-deny remains for blocked.example; this rule allows only the local
# APISIX path used by workload.py. Docker service names are not resolvable
# through the supervisor policy DNS, so use the container IP.
openshell --gateway "$GATEWAY" policy update "$NAME" \
    --rule-name apisix \
    --binary /usr/local/bin/python3.12 \
    --add-endpoint "${APISIX_IP}:9080:read-write:rest:enforce" \
    --wait

# Keep the sandbox main process running while the workload makes both requests.
openshell --gateway "$GATEWAY" sandbox exec -n "$NAME" --no-login-shell -- python /app/workload.py </dev/null

# Native telemetry lives in supervisor stderr, not in the workload filesystem.
bash "$HERE/collect.sh" "$since" "$SPOOL/ocsf.jsonl" "$sandbox_id"

mkdir -p "$(dirname "$RECEIPT")"
python3 - "$RECEIPT" "$sandbox_id" "$since" "$ALTPROBE_ID" "$binary_sha" "$REQUEST_URI" "$APISIX_IP" <<'PY'
import json
import sys
from pathlib import Path

path, sandbox, since, container, sha, request_uri, listener = sys.argv[1:]
Path(path).write_text(json.dumps({
    "sandbox_uid": sandbox,
    "since_ms": int(since) * 1000,
    "altprobe_container": container,
    "altprobe_sha256": sha,
    "request_uri": request_uri,
    "proxy_listener_ip": listener,
}, indent=2) + "\n", encoding="utf-8")
PY

echo
echo "Native OpenShell events collected from supervisor stderr."
echo "Run: python tests/verify_openshell.py --mode native"
