#!/usr/bin/env bash
# Start a real OpenShell gateway for the lab. Linux/WSL2 only.
set -euo pipefail

LAB_DIR="$(cd "$(dirname "${BASH_SOURCE[0]}")/.." && pwd)"
LOCAL_DIR="$LAB_DIR/.local"
TLS_DIR="$LOCAL_DIR/tls"
SUPERVISOR="$LOCAL_DIR/openshell-supervisor"
GATEWAY_IMAGE="${OPENSHELL_GATEWAY_IMAGE:-ghcr.io/nvidia/openshell/gateway:latest}"
SUPERVISOR_IMAGE="${OPENSHELL_SUPERVISOR_IMAGE:-ghcr.io/nvidia/openshell/supervisor:latest}"
PORT="${OPENSHELL_PORT:-8080}"
GATEWAY_NAME=altprobe-openshell-lab
CONTAINER_NAME="openshell-gateway-$GATEWAY_NAME"

command -v docker >/dev/null || { echo "missing: docker" >&2; exit 1; }

mkdir -p "$LOCAL_DIR" "$TLS_DIR"
if [ ! -x "$SUPERVISOR" ]; then
  name="openshell-supervisor-extract-$$"
  docker create --name "$name" "$SUPERVISOR_IMAGE" >/dev/null
  docker cp "$name:/openshell-supervisor" "$SUPERVISOR"
  docker rm "$name" >/dev/null
  chmod 0755 "$SUPERVISOR"
fi
if [ ! -f "$TLS_DIR/ca.crt" ]; then
  docker run --rm --user 0 -v "$TLS_DIR:/tls" "$GATEWAY_IMAGE" \
    generate-certs --output-dir /tls --server-san 127.0.0.1
fi

if docker container inspect "$CONTAINER_NAME" >/dev/null 2>&1; then
  binding=$(docker inspect -f "{{range index .HostConfig.PortBindings \"$PORT/tcp\"}}{{.HostIp}}:{{.HostPort}}{{end}}" "$CONTAINER_NAME")
  if [ "$binding" != "127.0.0.1:$PORT" ]; then
    echo "$CONTAINER_NAME was created on a different port; use the original OPENSHELL_PORT" >&2
    exit 1
  fi
  docker start "$CONTAINER_NAME"
else
  # The host-networked supervisor dials the gateway's listening port.
  docker run -d --name "$CONTAINER_NAME" \
    --user 0 --group-add 0 \
    -p "127.0.0.1:${PORT}:${PORT}" \
    -v altprobe-openshell-lab-state:/var/openshell \
    -v /var/run/docker.sock:/var/run/docker.sock \
    -v "$SUPERVISOR:/opt/openshell-supervisor:ro" \
    -v "$TLS_DIR:/tls:ro" \
    -e OPENSHELL_COMPUTE_DRIVER=docker \
    -e OPENSHELL_GRPC_ENDPOINT="https://127.0.0.1:${PORT}" \
    -e OPENSHELL_DOCKER_SUPERVISOR_BIN=/opt/openshell-supervisor \
    -e OPENSHELL_DB_URL=sqlite:/var/openshell/openshell.db \
    -e OPENSHELL_LOCAL_TLS_DIR=/tls \
    -e OPENSHELL_TLS_CERT=/tls/server/tls.crt \
    -e OPENSHELL_TLS_KEY=/tls/server/tls.key \
    -e OPENSHELL_TLS_CLIENT_CA=/tls/ca.crt \
    -e OPENSHELL_ENABLE_MTLS_AUTH=true \
    "$GATEWAY_IMAGE" --bind-address 0.0.0.0 --port "$PORT"
fi

docker ps --filter "name=$CONTAINER_NAME" --format '{{.Status}}'

if command -v openshell >/dev/null; then
  CERT_HOME="${HOME}/.config/openshell/gateways/$GATEWAY_NAME/mtls"
  mkdir -p "$CERT_HOME"
  install -m 600 "$TLS_DIR/ca.crt" "$TLS_DIR/client/tls.crt" "$TLS_DIR/client/tls.key" "$CERT_HOME/"
  if ! openshell --gateway "$GATEWAY_NAME" status >/dev/null 2>&1; then
    openshell gateway add "https://127.0.0.1:${PORT}" --local --name "$GATEWAY_NAME" || true
  fi

  # The gateway binds before its gRPC listener is ready; a fixed sleep makes
  # the script fail with a transient tls handshake EOF. Poll status instead.
  connected=0
  for _ in $(seq 1 60); do
    if openshell --gateway "$GATEWAY_NAME" status >/dev/null 2>&1; then connected=1; break; fi
    sleep 1
  done
  if [ "$connected" -eq 1 ]; then
    openshell --gateway "$GATEWAY_NAME" status
    openshell --gateway "$GATEWAY_NAME" settings set --global \
      --key ocsf_json_enabled --value true --yes
  else
    echo "gateway did not become ready on https://127.0.0.1:${PORT}" >&2
    docker logs "$CONTAINER_NAME" 2>&1 | tail -40 >&2 || true
    exit 1
  fi
else
  echo "openshell CLI not found; install it, then run:"
  echo "  openshell gateway add https://127.0.0.1:${PORT} --local --name $GATEWAY_NAME"
fi
