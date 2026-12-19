#!/usr/bin/env bash
# Build the workload image and run the native OpenShell microVM scenario.
set -euo pipefail
export PATH="$HOME/.local/bin:$PATH"

HERE="$(cd "$(dirname "${BASH_SOURCE[0]}")" && pwd)"
LAB_DIR="$(cd "$HERE/.." && pwd)"
IMAGE="${OPENSHELL_AGENT_IMAGE:-openshell-langchain:lab}"
NAME="${OPENSHELL_SANDBOX_NAME:-ai-$(date -u +%s)-$RANDOM}"
GATEWAY="${OPENSHELL_GATEWAY:-${OPENSHELL_GATEWAY_NAME:-altprobe-openshell-lab}}"
SPOOL="${OPENSHELL_SPOOL_DIR:-$LAB_DIR/openshell-logs}"
RECEIPT="${OPENSHELL_RUN_RECEIPT:-$LAB_DIR/.local/native-run.json}"
VM_STATE_DIR="${OPENSHELL_VM_STATE_DIR:-$HOME/.local/state/alertflex-openshell-lab/vm}"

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
host_kernel=$(uname -r)

openshell --gateway "$GATEWAY" status >/dev/null 2>&1 || {
    echo "OpenShell gateway $GATEWAY is not ready; start openshell/run_gateway.sh first" >&2
    exit 1
}

since=$(date -u +%s)
openshell --gateway "$GATEWAY" sandbox create --name "$NAME" --from "$IMAGE" --detach \
    --env "MODEL_URL=$MODEL_URL" -- \
    python -c 'import time; time.sleep(900)'
sandbox_id=$(openshell --gateway "$GATEWAY" sandbox get "$NAME" --output json |
    python3 -c 'import json, sys; print(json.load(sys.stdin)["id"])')
guest_kernel=$(openshell --gateway "$GATEWAY" sandbox exec -n "$NAME" -- uname -r |
    tr -d '\r' | tail -n 1)
[ -n "$guest_kernel" ] || { echo "cannot read the guest kernel version" >&2; exit 1; }
if [ "$guest_kernel" = "$host_kernel" ]; then
    echo "sandbox kernel $guest_kernel matches the host; expected an OpenShell microVM" >&2
    exit 1
fi

# Default-deny remains for blocked.example; this rule allows only the local
# APISIX path used by workload.py. Docker service names are not resolvable
# through the supervisor policy DNS, so use the container IP.
openshell --gateway "$GATEWAY" policy update "$NAME" \
    --rule-name apisix \
    --binary /usr/local/bin/python3.12 \
    --add-endpoint "${APISIX_IP}:9080:read-write:rest:enforce" \
    --wait

# Keep the sandbox main process running while the workload makes both requests.
openshell --gateway "$GATEWAY" sandbox exec -n "$NAME" --no-login-shell -- python /usr/local/bin/workload.py </dev/null
sleep 2

# Native telemetry is the supervisor's OCSF-JSON stderr captured by the VM
# driver in the host state directory.
OPENSHELL_VM_STATE_DIR="$VM_STATE_DIR" bash "$HERE/collect.sh" \
    "$since" "$SPOOL/ocsf.jsonl" "$sandbox_id"

mkdir -p "$(dirname "$RECEIPT")"
python3 - "$RECEIPT" "$sandbox_id" "$NAME" "$since" "$ALTPROBE_ID" "$binary_sha" \
    "$REQUEST_URI" "$APISIX_IP" "$GATEWAY" "$VM_STATE_DIR" "$host_kernel" "$guest_kernel" <<'PY'
import json
import sys
from pathlib import Path

(path, sandbox, name, since, container, sha, request_uri, listener,
 gateway, state_dir, host_kernel, guest_kernel) = sys.argv[1:]
Path(path).write_text(json.dumps({
    "sandbox_uid": sandbox,
    "sandbox_name": name,
    "since_ms": int(since) * 1000,
    "altprobe_container": container,
    "altprobe_sha256": sha,
    "request_uri": request_uri,
    "proxy_listener_ip": listener,
    "gateway_name": gateway,
    "vm_state_dir": state_dir,
    "host_kernel": host_kernel,
    "guest_kernel": guest_kernel,
}, indent=2) + "\n", encoding="utf-8")
PY

echo
echo "Native OpenShell microVM events collected from the supervisor stderr log."
echo "Guest kernel: $guest_kernel (host: $host_kernel)"
echo "Run: python tests/verify_openshell.py --mode native"
